param(
  [string]$WinDivertRoot = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$bat = Join-Path $root "build-windows.bat"
if ($WinDivertRoot -ne "") {
  & $bat $WinDivertRoot
} else {
  & $bat
}
exit $LASTEXITCODE
