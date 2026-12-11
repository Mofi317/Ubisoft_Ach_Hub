# Build standalone EXE(s) via PyInstaller and generate SHA256SUMS.txt
# Usage:
#   .\build_exe.ps1                -> builds Full All-in-One EXE (dist\Ubisoft_Ach_Hub_v1.0.0.exe)
#   .\build_exe.ps1 -Mode public   -> builds clean Public Release EXE (dist\Ubisoft_Ach_Hub_v1.0.0_Public.exe)
#   .\build_exe.ps1 -Mode both     -> builds both Full and Public EXEs
param(
    [ValidateSet("full", "public", "both")]
    [string]$Mode = "full"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$AppVersion = "1.0.0"

Write-Host "[1/3] Running unit tests (pytest)..." -ForegroundColor Cyan
python -m pytest -q
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed. Aborting EXE build."
}

$modesToBuild = if ($Mode -eq "both") { @("public", "full") } else { @($Mode) }

foreach ($m in $modesToBuild) {
    Write-Host "[2/3] Building mode='$m' (v$AppVersion) via PyInstaller..." -ForegroundColor Cyan
    $env:UBIHUB_BUILD_MODE = $m
    python -m PyInstaller --noconfirm --clean Ubisoft_Ach_Hub.spec
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed for mode='$m'."
    }
    $exeName = if ($m -eq "public") { "Ubisoft_Ach_Hub_v${AppVersion}_Public.exe" } else { "Ubisoft_Ach_Hub_v${AppVersion}.exe" }
    $exePath = Join-Path $PSScriptRoot "dist\$exeName"
    $sizeMb = [math]::Round((Get-Item $exePath).Length / 1MB, 2)
    Write-Host "Build succeeded ($m): $exePath ($sizeMb MB)" -ForegroundColor Green
}

Write-Host "[3/3] Generating dist\SHA256SUMS.txt..." -ForegroundColor Cyan
$distDir = Join-Path $PSScriptRoot "dist"
$exes = Get-ChildItem -Path $distDir -Filter "Ubisoft_Ach_Hub_v${AppVersion}*.exe" -File | Sort-Object Name
$lines = @()
foreach ($exe in $exes) {
    $hash = (Get-FileHash -Path $exe.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $lines += "$hash  $($exe.Name)"
}
$sumsPath = Join-Path $distDir "SHA256SUMS.txt"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($sumsPath, (($lines -join "`n") + "`n"), $utf8NoBom)
Write-Host "Wrote checksums: $sumsPath" -ForegroundColor Green
Get-Content $sumsPath
