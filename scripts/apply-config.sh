#!/usr/bin/env bash
# Apply a repository profile to /etc/kestrel/kestrel.toml using the same
# path rewriting/install logic as kestrel-menu, then restart the service.
#
# Usage: scripts/apply-config.sh [profile]     (default: all-best)
#   profile may be a name from examples/proven, examples/ab, or a .toml path.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
profile="${1:-all-best}"

python3 - "$repo" "$profile" <<'PY'
import importlib.util
import os
import pathlib
import sys

repo = pathlib.Path(sys.argv[1])
profile = sys.argv[2]
candidates = [
    repo / "examples" / "proven" / (profile if profile.endswith(".toml") else profile + ".toml"),
    repo / "examples" / "ab" / (profile if profile.endswith(".toml") else profile + ".toml"),
    pathlib.Path(profile),
]
path = next((p for p in candidates if p.is_file()), None)
if path is None:
    sys.exit(f"profile not found: {profile}")
spec = importlib.util.spec_from_file_location("kestrel_menu", repo / "tools" / "kestrel-menu.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
app = module.App()
if not app.kestrel:
    sys.exit("kestrel binary not found")
prepared, files = app.prepare_config(str(path))
try:
    app.install_config_privileged(prepared, files)
finally:
    try:
        os.unlink(prepared)
    except OSError:
        pass
check = app._run([app.kestrel, "config", "check", "--config", "/etc/kestrel/kestrel.toml"])
if check is None or check.returncode != 0:
    sys.exit("installed config failed check: " + app.last_error(check))
proc = app.sudo_run(["systemctl", "restart", "kestrel"])
if proc.returncode != 0:
    sys.exit("config installed but restart failed: " + app.last_error(proc))
app.state["config"] = str(path)
module.save_state(app.state)
print(f"applied {path.name}; installed {len(files)} files; service restarted")
PY
