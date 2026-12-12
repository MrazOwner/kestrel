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

Полная пошаговая инструкция для тестеров лежит в отдельном текстовом файле
`BUILD-WINDOWS.txt` в корне репозитория. Ниже краткая версия.

Requirements:

- Windows 10/11 x64.
- Visual Studio Build Tools with MSVC 2022 (C++23), CMake 3.25+, Ninja.
- WinDivert SDK, for example WinDivert-2.2.2-A, from the official release.

From a Developer PowerShell:

```powershell
cmake -S . -B build/windows -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DKESTREL_WINDIVERT_ROOT=C:\tools\WinDivert-2.2.2-A
cmake --build build/windows

copy C:\tools\WinDivert-2.2.2-A\x64\WinDivert.dll build\windows\
copy C:\tools\WinDivert-2.2.2-A\x64\WinDivert.sys build\windows\
```

Or use the helper:

```powershell
.\scripts\build-windows.ps1 -WinDivertRoot C:\tools\WinDivert-2.2.2-A
```

## Run with the proven profile

Start an elevated PowerShell in the repository root. The WinDivert driver is
installed on first open, so administrator rights are required.

```powershell
.\build\windows\kestrel.exe config check --config examples\proven\all-best.toml
.\build\windows\kestrel.exe doctor
.\build\windows\kestrel.exe run --config examples\proven\all-best.toml
```

`all-best.toml` references `../lists` and `../blobs`, which resolve relative to
the config file, so running from the repository works as is. If you move the
config, copy `examples/lists` and `examples/blobs` next to it.

Stop with Ctrl+C. The backend accepts held packets on shutdown and prints
counters.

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
