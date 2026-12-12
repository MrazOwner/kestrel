# Windows (minimal)

Windows support is a separate data path, not a port of nftables/NFQUEUE. The
shared engine, config, strategies, L7 and QUIC code are reused unchanged; only
packet interception and the daemon lifecycle are platform-specific.

## How the OS is selected

There is no runtime autodetection: the platform backend is chosen at build
time by CMake. On Linux the binary links libnftables/libnetfilter_queue; on
Windows it links WinDivert. The result is one native binary per OS with the
same CLI and the same config files. There is nothing to enable at runtime.

## Layout

- `src/windows/win_app.cc` - implements `kestrel run` for Windows.
- `src/windows/win_divert.cc` - WinDivert capture/reinjection backend around
  the shared `engine::Pipeline`.
- `src/windows/win_commands.cc` - minimal `status`, `dump`, `doctor`,
  `selftest` for Windows.
- Linux-only sources (`src/nfqueue`, `src/app/daemon.cc`, `app/ctl.cc`,
  capture, systemd) are excluded from the Windows target by `src/CMakeLists.txt`.

## Build

1. Download WinDivert 2.2.2-A (x64) from
   https://github.com/basil00/WinDivert/releases
   direct: https://github.com/basil00/WinDivert/releases/download/v2.2.2-A/WinDivert-2.2.2-A.zip
2. Extract it into `third_party\windivert` (the folder already exists with a
   README) so that the layout is:
   `windivert.h`, `x64\WinDivert.lib`, `x64\WinDivert.dll`, `x64\WinDivert64.sys`.
3. Run `build-windows.bat` from the repository root.

The script finds any installed Visual Studio or Build Tools version (2017,
2019, 2022, 2026/18), loads its MSVC environment with `vcvars64.bat` and builds
with the version-independent NMake generator, so it does not depend on CMake
knowing a particular Visual Studio generator. Ninja is not required. A custom
SDK path can be passed as the first argument:
`build-windows.bat C:\tools\WinDivert-2.2.2-A`. The script also detects an SDK
in `src\windows\windivert`, but `third_party\windivert` is the canonical path.
The output is `build\windows\kestrel.exe` with WinDivert next to it.

The full step-by-step Russian instructions are in `BUILD-WINDOWS.txt`.
WinDivert files are no longer ignored by git, so `third_party/windivert` can be
committed together with the project if desired.

## Run with the proven profile

Start an elevated PowerShell in the repository root. The WinDivert driver is
installed on first open, so administrator rights are required.

```powershell
.\build\windows\kestrel.exe config check --config examples\proven\all-best.toml
.\build\windows\kestrel.exe doctor
.\run-windows.bat
```

`run-windows.bat` elevates itself through UAC and starts the proven profile.

`all-best.toml` references `../lists` and `../blobs`, which resolve relative to
the config file (both `/` and `\` separators are accepted). If you move the
config without the example directories, use the self-contained
`examples/proven/all-best-inline.toml` instead: its lists and UDP blobs are
embedded inside the TOML.

Stop with Ctrl+C. The backend accepts held packets on shutdown and prints
counters.

## GitHub Actions build (no local Visual Studio)

The repository contains `.github/workflows/windows-build.yml`. Push to GitHub,
open the Actions tab, select `windows-build` and press `Run workflow` (or push
to `main`). After the run finishes, download the `kestrel-windows` artifact.
It contains `kestrel.exe`, `WinDivert.dll`, `WinDivert64.sys`, the example
profiles and `BUILD-WINDOWS.txt`, so it can be unpacked and run without a local
Visual Studio and without a separate WinDivert download.

## What works and what does not

Works:

- the same strategies as Linux: split, disorder, multisplit, fake, ipfrag,
  seqovl, udp-fake, QUIC desync;
- the same config files, `config check`, `probe`, `explain`;
- foreground interception with WinDivert and basic counters.

Not implemented yet:

- Windows service, autostart and elevated install script;
- `status`/`dump` over a named pipe (commands print a stub for now);
- packet capture (`--capture`) and pcapng;
- local DPI laboratory: tests run on real machines by testers;
- kestrel-menu.

## Known risks

- WinDivert is a kernel driver: Defender, antivirus and corporate policies may
  block it. Testers may need an exclusion and administrator rights.
- Windows TCP stack retransmits and holds behave differently from Linux; the
  engine is shared but the backend needs real-world validation.
- Reinjected packets must not loop back into the capture; the minimal backend
  relies on WinDivert send semantics and is the first thing to watch in logs.
- Minimal `doctor` only checks administrator rights and the WinDivert DLL.
