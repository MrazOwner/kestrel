WinDivert SDK goes here (Windows build only).

Download WinDivert 2.2.2-A x64:
  https://github.com/basil00/WinDivert/releases
  https://github.com/basil00/WinDivert/releases/download/v2.2.2-A/WinDivert-2.2.2-A.zip

Extract into this directory so the layout is:

  third_party/windivert/windivert.h
  third_party/windivert/x64/WinDivert.lib
  third_party/windivert/x64/WinDivert.dll
  third_party/windivert/x64/WinDivert.sys

Then from the repository root run:
  build-windows.bat

The build script also accepts another SDK location:
  build-windows.bat C:\tools\WinDivert-2.2.2-A

These files are local build dependencies and are ignored by git.
