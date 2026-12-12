param(
  [Parameter(Mandatory = $true)][string]$WinDivertRoot,
  [string]$BuildDir = "build/windows",
  [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

cmake -S . -B $BuildDir -G Ninja -DCMAKE_BUILD_TYPE=$Configuration `
  -DKESTREL_WINDIVERT_ROOT="$WinDivertRoot"
cmake --build $BuildDir

$arch = "x64"
foreach ($file in @("WinDivert.dll", "WinDivert.sys")) {
  $source = Join-Path $WinDivertRoot "$arch\$file"
  if (Test-Path $source) {
    Copy-Item $source (Join-Path $BuildDir $file) -Force
  }
}

Write-Host ""
Write-Host "Built: $BuildDir\kestrel.exe"
Write-Host "Run elevated: .\$BuildDir\kestrel.exe run --config examples\proven\all-best.toml"
