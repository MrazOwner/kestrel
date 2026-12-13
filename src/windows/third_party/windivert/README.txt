WinDivert SDK goes here (Windows build only).

Download WinDivert 2.2.2-A x64:
  https://github.com/basil00/WinDivert/releases
  https://github.com/basil00/WinDivert/releases/download/v2.2.2-A/WinDivert-2.2.2-A.zip

Extract into this directory so the layout is:

  src/windows/third_party/windivert/windivert.h
  src/windows/third_party/windivert/x64/WinDivert.lib
  src/windows/third_party/windivert/x64/WinDivert.dll
  src/windows/third_party/windivert/x64/WinDivert64.sys

Then from the repository root run:
  build-windows.bat

The build script also accepts another SDK location:
  build-windows.bat C:\tools\WinDivert-2.2.2-A

These files can stay local or be committed to git together with the project
(src/windows/third_party/windivert is no longer ignored). Include LICENSE from the archive
when committing them.
