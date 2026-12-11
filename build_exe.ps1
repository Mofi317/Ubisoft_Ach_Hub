# Build standalone Ubisoft_Ach_Hub.exe via PyInstaller
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "[1/2] Running unit tests (pytest)..." -ForegroundColor Cyan
python -m pytest -q
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed. Aborting EXE build."
}

Write-Host "[2/2] Building dist\Ubisoft_Ach_Hub.exe..." -ForegroundColor Cyan
python -m PyInstaller --noconfirm --clean Ubisoft_Ach_Hub.spec
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller build failed."
}

$exe = Join-Path $PSScriptRoot "dist\Ubisoft_Ach_Hub.exe"
$sizeMb = [math]::Round((Get-Item $exe).Length / 1MB, 2)
Write-Host "Build succeeded: $exe ($sizeMb MB)" -ForegroundColor Green
