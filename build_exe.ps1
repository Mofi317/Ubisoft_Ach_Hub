# Build standalone EXE(s) via PyInstaller
# Usage:
#   .\build_exe.ps1                -> builds personal Full EXE (dist\Ubisoft_Ach_Hub.exe)
#   .\build_exe.ps1 -Mode public   -> builds clean Public Release EXE (dist\Ubisoft_Ach_Hub_v2.0_Public.exe)
#   .\build_exe.ps1 -Mode both     -> builds both Full and Public EXEs
param(
    [ValidateSet("full", "public", "both")]
    [string]$Mode = "full"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "[1/2] Running unit tests (pytest)..." -ForegroundColor Cyan
python -m pytest -q
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed. Aborting EXE build."
}

$modesToBuild = if ($Mode -eq "both") { @("public", "full") } else { @($Mode) }

foreach ($m in $modesToBuild) {
    Write-Host "[2/2] Building mode='$m' via PyInstaller..." -ForegroundColor Cyan
    $env:UBIHUB_BUILD_MODE = $m
    python -m PyInstaller --noconfirm --clean Ubisoft_Ach_Hub.spec
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed for mode='$m'."
    }
    $exeName = if ($m -eq "public") { "Ubisoft_Ach_Hub_v2.0_Public.exe" } else { "Ubisoft_Ach_Hub.exe" }
    $exePath = Join-Path $PSScriptRoot "dist\$exeName"
    $sizeMb = [math]::Round((Get-Item $exePath).Length / 1MB, 2)
    Write-Host "Build succeeded ($m): $exePath ($sizeMb MB)" -ForegroundColor Green
}
