<#
.SYNOPSIS
    Builds all 6 Universal Ubisoft Achievement Proxy & Side-load DLLs (Uplay R1, R2 & version.dll Side-load, x86 & x64).

.DESCRIPTION
    Reproducible MinGW-w64 build script documenting the exact compiler toolchains and flags:
      - 32-bit (x86): MSYS2 MinGW32 (`i686-w64-mingw32` g++) with `-Wl,--enable-stdcall-fixup -Wl,--kill-at`
      - 64-bit (x64): MSYS2 UCRT64 or MinGW64 (`x86_64-w64-mingw32` g++)
      - Static C/C++ runtime linking (`-static -static-libgcc -static-libstdc++`) so the output DLLs
        depend ONLY on standard Windows OS DLLs (`KERNEL32.dll`, `SHELL32.dll`, `msvcrt.dll` / UCRT).

.PARAMETER MsysRoot
    Root directory of MSYS2 installation (defaults to `C:\msys64`).

.PARAMETER OutDir
    Destination directory for the compiled DLLs (defaults to `..\runtime\proxy`).
#>
param(
    [string]$MsysRoot = "C:\msys64",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RepoRoot = Split-Path -Parent $ScriptDir

if (-not $OutDir) {
    $OutDir = Join-Path $RepoRoot "runtime\proxy"
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$Gpp32 = Join-Path $MsysRoot "mingw32\bin\g++.exe"
$Gpp64Candidates = @(
    (Join-Path $MsysRoot "ucrt64\bin\g++.exe"),
    (Join-Path $MsysRoot "mingw64\bin\g++.exe")
)
$Gpp64 = $Gpp64Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not (Test-Path $Gpp32)) {
    throw "32-bit MinGW g++ not found at: $Gpp32"
}
if (-not $Gpp64) {
    throw "64-bit MinGW/UCRT64 g++ not found under: $MsysRoot"
}

$CommonFlags = @(
    "-shared",
    "-O2",
    "-s",
    "-std=c++17",
    "-Wall",
    "-Wextra",
    "-static",
    "-static-libgcc",
    "-static-libstdc++",
    # Same source + same toolchain = byte-identical DLLs: no build time in the PE header, and no
    # preferred image base derived from the output path (ASLR relocates the DLL at load time anyway).
    "-Wl,--no-insert-timestamp",
    "-Wl,--disable-auto-image-base"
)
$X86LinkerFlags = @(
    "-Wl,--enable-stdcall-fixup",
    "-Wl,--kill-at"
)
$SysLibs = @("-lshell32")

$OldPath = $env:PATH
try {
    # 1. Build 32-bit (x86) R1, R2 & Side-load proxies
    $env:PATH = "$(Split-Path -Parent $Gpp32);$OldPath"
    Write-Host "[1/6] Building uplay_r1_proxy32.dll (x86)..." -ForegroundColor Cyan
    & $Gpp32 @CommonFlags @X86LinkerFlags `
        (Join-Path $ScriptDir "uplay_r1_proxy.cpp") `
        (Join-Path $ScriptDir "uplay_r1_proxy32.def") `
        -o (Join-Path $OutDir "uplay_r1_proxy32.dll") `
        @SysLibs
    if ($LASTEXITCODE -ne 0) { throw "uplay_r1_proxy32.dll build failed." }

    Write-Host "[2/6] Building uplay_r2_proxy32.dll (x86)..." -ForegroundColor Cyan
    & $Gpp32 @CommonFlags @X86LinkerFlags `
        (Join-Path $ScriptDir "uplay_r2_proxy.cpp") `
        (Join-Path $ScriptDir "uplay_r2_proxy32.def") `
        -o (Join-Path $OutDir "uplay_r2_proxy32.dll") `
        @SysLibs
    if ($LASTEXITCODE -ne 0) { throw "uplay_r2_proxy32.dll build failed." }

    Write-Host "[3/6] Building uplay_r1_sideload32.dll (x86 version.dll IAT Hook)..." -ForegroundColor Cyan
    & $Gpp32 @CommonFlags @X86LinkerFlags `
        (Join-Path $ScriptDir "uplay_r1_sideload.cpp") `
        (Join-Path $ScriptDir "uplay_r1_sideload32.def") `
        -o (Join-Path $OutDir "uplay_r1_sideload32.dll") `
        @SysLibs
    if ($LASTEXITCODE -ne 0) { throw "uplay_r1_sideload32.dll build failed." }

    # 2. Build 64-bit (x64) R1, R2 & Side-load proxies
    $env:PATH = "$(Split-Path -Parent $Gpp64);$OldPath"
    Write-Host "[4/6] Building uplay_r1_proxy64.dll (x64)..." -ForegroundColor Cyan
    & $Gpp64 @CommonFlags `
        (Join-Path $ScriptDir "uplay_r1_proxy.cpp") `
        (Join-Path $ScriptDir "uplay_r1_proxy64.def") `
        -o (Join-Path $OutDir "uplay_r1_proxy64.dll") `
        @SysLibs
    if ($LASTEXITCODE -ne 0) { throw "uplay_r1_proxy64.dll build failed." }

    Write-Host "[5/6] Building uplay_r2_proxy64.dll (x64)..." -ForegroundColor Cyan
    & $Gpp64 @CommonFlags `
        (Join-Path $ScriptDir "uplay_r2_proxy.cpp") `
        (Join-Path $ScriptDir "uplay_r2_proxy64.def") `
        -o (Join-Path $OutDir "uplay_r2_proxy64.dll") `
        @SysLibs
    if ($LASTEXITCODE -ne 0) { throw "uplay_r2_proxy64.dll build failed." }

    Write-Host "[6/6] Building uplay_r1_sideload64.dll (x64 version.dll IAT Hook)..." -ForegroundColor Cyan
    & $Gpp64 @CommonFlags `
        (Join-Path $ScriptDir "uplay_r1_sideload.cpp") `
        (Join-Path $ScriptDir "uplay_r1_sideload64.def") `
        -o (Join-Path $OutDir "uplay_r1_sideload64.dll") `
        @SysLibs
    if ($LASTEXITCODE -ne 0) { throw "uplay_r1_sideload64.dll build failed." }

    Write-Host "`nAll 6 proxy & side-load DLLs built successfully in: $OutDir" -ForegroundColor Green
    Get-ChildItem -Path $OutDir -Filter "uplay_r*.dll" | Sort-Object Name | ForEach-Object {
        $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host ("  {0,-24} {1,8} B   SHA256={2}" -f $_.Name, $_.Length, $hash)
    }
} finally {
    $env:PATH = $OldPath
}
