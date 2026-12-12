@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "ROOT=%CD%"
set "EXE=%ROOT%\build\windows\kestrel.exe"
if exist "%ROOT%\build\windows\Release\kestrel.exe" set "EXE=%ROOT%\build\windows\Release\kestrel.exe"
if not exist "%EXE%" (
  echo Build first: build-windows.bat
  pause
  exit /b 1
)

rem Elevate this script if it is not already running as administrator.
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
