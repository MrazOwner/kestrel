@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "ROOT=%CD%"
set "LOG=%ROOT%\build-windows.log"

rem WinDivert can be passed as the first argument. Otherwise the script looks
rem in third_party\windivert, then src\windows\windivert.
set "WINROOT="
if not "%~1"=="" set "WINROOT=%~1"
if not defined WINROOT if exist "%ROOT%\third_party\windivert\windivert.h" set "WINROOT=%ROOT%\third_party\windivert"
if not defined WINROOT if exist "%ROOT%\src\windows\windivert\windivert.h" set "WINROOT=%ROOT%\src\windows\windivert"
if not defined WINROOT if exist "%ROOT%\windivert\windivert.h" set "WINROOT=%ROOT%\windivert"

if not defined WINROOT goto need_windivert
if not exist "%WINROOT%\windivert.h" goto need_windivert
if not exist "%WINROOT%\x64\WinDivert.lib" goto need_windivert

where cmake >nul 2>nul
if errorlevel 1 goto need_cmake

rem Find the MSVC environment for any installed Visual Studio / Build Tools
rem version (2017, 2019, 2022, 2026/18, ...).
if not defined VSCMD_ARG_TGT_ARCH goto find_vs
goto have_env

:find_vs
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find VC\Auxiliary\Build\vcvars64.bat`) do call "%%i"
if defined VSCMD_ARG_TGT_ARCH goto have_env
for /d %%d in ("%ProgramFiles%\Microsoft Visual Studio\*") do if exist "%%d\BuildTools\VC\Auxiliary\Build\vcvars64.bat" call "%%d\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if defined VSCMD_ARG_TGT_ARCH goto have_env
for /d %%d in ("%ProgramFiles%\Microsoft Visual Studio\*") do if exist "%%d\Community\VC\Auxiliary\Build\vcvars64.bat" call "%%d\Community\VC\Auxiliary\Build\vcvars64.bat"
if defined VSCMD_ARG_TGT_ARCH goto have_env
for /d %%d in ("%ProgramFiles%\Microsoft Visual Studio\*") do if exist "%%d\Professional\VC\Auxiliary\Build\vcvars64.bat" call "%%d\Professional\VC\Auxiliary\Build\vcvars64.bat"
if defined VSCMD_ARG_TGT_ARCH goto have_env
for /d %%d in ("%ProgramFiles%\Microsoft Visual Studio\*") do if exist "%%d\Enterprise\VC\Auxiliary\Build\vcvars64.bat" call "%%d\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
if defined VSCMD_ARG_TGT_ARCH goto have_env
where cl >nul 2>nul
if not errorlevel 1 goto have_env
goto need_vs

:have_env
echo === compiler ===
where cl
echo.
set "WINROOT_CMAKE=%WINROOT:\=/%"

if exist "%ROOT%\build\windows\CMakeCache.txt" (
  findstr /C:"CMAKE_GENERATOR:INTERNAL=NMake Makefiles" "%ROOT%\build\windows\CMakeCache.txt" >nul
  if errorlevel 1 (
    echo Removing old build\windows configured with another generator...
    rmdir /s /q "%ROOT%\build\windows"
  )
)

echo === configuring ===
cmake -S "%ROOT%" -B "%ROOT%\build\windows" -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release -DKESTREL_WINDIVERT_ROOT="%WINROOT_CMAKE%" > "%LOG%" 2>&1
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo Configure failed. Full log:
  type "%LOG%"
  goto failed
)

echo === building ===
cmake --build "%ROOT%\build\windows" >> "%LOG%" 2>&1
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo Build failed. Full log:
  type "%LOG%"
  goto failed
)

rem The executable may be at the build root or in a per-config subdirectory,
rem depending on the generator and CMake version. Search the whole build tree.
set "EXE="
if exist "%ROOT%\build\windows\kestrel.exe" set "EXE=%ROOT%\build\windows\kestrel.exe"
if not defined EXE if exist "%ROOT%\build\windows\Release\kestrel.exe" set "EXE=%ROOT%\build\windows\Release\kestrel.exe"
if not defined EXE if exist "%ROOT%\build\windows\Debug\kestrel.exe" set "EXE=%ROOT%\build\windows\Debug\kestrel.exe"
if not defined EXE for /r "%ROOT%\build" %%f in (kestrel.exe) do if not defined EXE set "EXE=%%f"

if not defined EXE (
  echo.
  echo Build reported success but kestrel.exe was not found.
  echo Files under build\windows:
  dir /s /b "%ROOT%\build\windows"
  goto failed
)

for %%d in ("%EXE%") do set "EXEDIR=%%~dpd"
copy /Y "%WINROOT%\x64\WinDivert.dll" "%EXEDIR%" >nul
if exist "%WINROOT%\x64\WinDivert64.sys" (
  copy /Y "%WINROOT%\x64\WinDivert64.sys" "%EXEDIR%" >nul
) else (
  copy /Y "%WINROOT%\x64\WinDivert.sys" "%EXEDIR%" >nul
)

echo.
echo === done ===
echo Built: %EXE%
echo WinDivert.dll and WinDivert64.sys copied next to it.
echo Build log: %LOG%
echo Run as administrator: run-windows.bat
exit /b 0

:need_windivert
echo.
echo WinDivert not found.
echo.
echo Download WinDivert 2.2.2-A (x64) from:
echo   https://github.com/basil00/WinDivert/releases
echo   direct: https://github.com/basil00/WinDivert/releases/download/v2.2.2-A/WinDivert-2.2.2-A.zip
echo.
echo Put it in third_party\windivert so these files exist:
echo   third_party\windivert\windivert.h
echo   third_party\windivert\x64\WinDivert.lib
echo   third_party\windivert\x64\WinDivert.dll
echo   third_party\windivert\x64\WinDivert64.sys
echo.
echo The folder third_party\windivert exists in the repository.
echo src\windows\windivert is detected too.
echo Or pass another path: build-windows.bat C:\tools\WinDivert-2.2.2-A
pause
exit /b 1

:need_cmake
echo CMake was not found in PATH. Install CMake 3.25+ and reopen the console.
pause
exit /b 1

:need_vs
echo.
echo No MSVC compiler found.
echo Install "Desktop development with C++" in any Visual Studio or Build Tools
echo version (2017, 2019, 2022, 2026/18), then rerun this script.
pause
exit /b 1

:failed
echo.
echo Build failed. Log saved to: %LOG%
echo Send this log to the developer.
pause
exit /b 1
