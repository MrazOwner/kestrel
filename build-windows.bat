@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "ROOT=%CD%"

rem WinDivert can be passed as the first argument. Otherwise the script looks
rem in third_party\windivert, then in src\windows\windivert.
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

rem Pick up the MSVC environment automatically unless this is already a
rem Developer Command Prompt.
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VSCMD_ARG_TGT_ARCH if exist "%VSWHERE%" for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%i\VC\Auxiliary\Build\vcvars64.bat"
if not defined VSCMD_ARG_TGT_ARCH goto need_vs

rem Drop a previous Ninja cache so the Visual Studio generator can configure.
if exist "%ROOT%\build\windows\CMakeCache.txt" (
  findstr /C:"CMAKE_GENERATOR:INTERNAL=Visual Studio 17 2022" "%ROOT%\build\windows\CMakeCache.txt" >nul
  if errorlevel 1 (
    echo Removing old build\windows configured with another generator...
    rmdir /s /q "%ROOT%\build\windows"
  )
)

echo === configuring ===
cmake -S "%ROOT%" -B "%ROOT%\build\windows" -G "Visual Studio 17 2022" -A x64 -DKESTREL_WINDIVERT_ROOT="%WINROOT%"
if errorlevel 1 goto failed

echo === building ===
cmake --build "%ROOT%\build\windows" --config Release
if errorlevel 1 goto failed

set "EXEDIR=%ROOT%\build\windows"
if exist "%ROOT%\build\windows\Release\kestrel.exe" set "EXEDIR=%ROOT%\build\windows\Release"
if not exist "%EXEDIR%\kestrel.exe" goto failed

copy /Y "%WINROOT%\x64\WinDivert.dll" "%EXEDIR%\" >nul
copy /Y "%WINROOT%\x64\WinDivert.sys" "%EXEDIR%\" >nul

echo.
echo === done ===
echo Built: %EXEDIR%\kestrel.exe
echo WinDivert.dll and WinDivert.sys copied next to it.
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
echo   third_party\windivert\x64\WinDivert.sys
echo.
echo The folder third_party\windivert already exists in the repository.
echo If you prefer src\windows\windivert, that location is detected too.
echo Or pass another path: build-windows.bat C:\tools\WinDivert-2.2.2-A
exit /b 1

:need_cmake
echo CMake was not found in PATH. Install CMake 3.25+ and reopen the console.
exit /b 1

:need_vs
echo.
echo Visual Studio 2022 C++ tools were not found.
echo Install "Desktop development with C++" (MSVC v143 + Windows SDK) and rerun,
echo or run this script from "x64 Native Tools Command Prompt for VS 2022".
exit /b 1

:failed
echo.
echo Build failed. Send the full output above to the developer.
exit /b 1
