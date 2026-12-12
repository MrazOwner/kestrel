@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "ROOT=%CD%"

rem The executable can be at the build root or in a per-config subdirectory;
rem search the whole build tree so a valid build is always found.
set "EXE="
if exist "%ROOT%\build\windows\kestrel.exe" set "EXE=%ROOT%\build\windows\kestrel.exe"
if not defined EXE if exist "%ROOT%\build\windows\Release\kestrel.exe" set "EXE=%ROOT%\build\windows\Release\kestrel.exe"
if not defined EXE if exist "%ROOT%\build\windows\Debug\kestrel.exe" set "EXE=%ROOT%\build\windows\Debug\kestrel.exe"
if not defined EXE for /r "%ROOT%\build" %%f in (kestrel.exe) do if not defined EXE set "EXE=%%f"

if not defined EXE (
  echo kestrel.exe not found under build\.
  echo Build first: build-windows.bat
  pause
  exit /b 1
)

echo Found: %EXE%

fltmc >nul 2>nul
if errorlevel 1 (
  echo Elevating to administrator...
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

echo Running kestrel with examples\proven\all-best.toml
echo Stop with Ctrl+C. Keep this window open.
"%EXE%" run --config examples\proven\all-best.toml
pause
