# Build `--onedir` standalone release package(s) via PyInstaller and zip into dist/
# Usage:
#   .\build_exe.ps1                -> builds Full All-in-One ZIP (dist\Ubisoft_Ach_Hub_v1.3.3_Full_AIO.zip)
#   .\build_exe.ps1 -Mode public   -> builds clean Public Release ZIP (dist\Ubisoft_Ach_Hub_v1.3.3_Public.zip)
#   .\build_exe.ps1 -Mode both     -> builds both Full AIO and Public ZIPs + dist\SHA256SUMS.txt
param(
    [ValidateSet("full", "public", "both")]
    [string]$Mode = "full"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$AppVersion = (python -c "from core.version import __version__; print(__version__)").Trim()
if ($LASTEXITCODE -ne 0 -or -not $AppVersion) {
    throw "Could not read __version__ from core/version.py"
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

Write-Host "[1/4] Running unit tests (pytest)..." -ForegroundColor Cyan
python -m pytest -q
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed. Aborting build."
}

$modesToBuild = if ($Mode -eq "both") { @("public", "full") } else { @($Mode) }

foreach ($m in $modesToBuild) {
    $dirName = if ($m -eq "public") {
        "Ubisoft_Ach_Hub_v${AppVersion}_Public"
    } else {
        "Ubisoft_Ach_Hub_v${AppVersion}_Full_AIO"
    }
    $outDir = Join-Path $PSScriptRoot "dist\$dirName"
    $zipPath = Join-Path $PSScriptRoot "dist\${dirName}.zip"

    Write-Host "[2/4] Building --onedir mode='$m' (v$AppVersion) via PyInstaller..." -ForegroundColor Cyan
    $userData = @("save_vault", "deploy_backups", "hub_config.json") | Where-Object { Test-Path (Join-Path $outDir $_) }
    if ($userData) {
        throw "$outDir holds Hub user data ($($userData -join ', ')). Move it to a safe place, then build again."
    }
    if (Test-Path $outDir) { Remove-Item -Path $outDir -Recurse -Force }
    if (Test-Path $zipPath) { Remove-Item -Path $zipPath -Force }

    $env:UBIHUB_BUILD_MODE = $m
    python -m PyInstaller --noconfirm --clean Ubisoft_Ach_Hub.spec
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed for mode='$m'."
    }

    Write-Host "[3/4] Staging root files (games_db.json, runtime/, HOW_TO_USE.txt) & creating ZIP..." -ForegroundColor Cyan

    # Place games_db.json directly beside Ubisoft_Ach_Hub.exe (NOT inside _internal/)
    Copy-Item -Path (Join-Path $PSScriptRoot "games_db.json") -Destination (Join-Path $outDir "games_db.json") -Force

    # Stage runtime/ directly beside Ubisoft_Ach_Hub.exe (NOT inside _internal/)
    $srcRuntime = Join-Path $PSScriptRoot "runtime"
    $dstRuntime = Join-Path $outDir "runtime"
    New-Item -ItemType Directory -Path $dstRuntime -Force | Out-Null

    # Verify pre-compiled MSVC /MT ach_core universal hook DLLs are present in runtime/proxy/
    $achCoreDlls = @(
        "ach_core32.dll",
        "ach_core64.dll"
    )
    # Auto-build open-source proxy & version.dll side-load DLLs if missing and MSYS2 is available
    $openSourceProxyDlls = @(
        "uplay_r1_proxy32.dll",
        "uplay_r1_proxy64.dll",
        "uplay_r2_proxy32.dll",
        "uplay_r2_proxy64.dll",
        "uplay_r1_sideload32.dll",
        "uplay_r1_sideload64.dll"
    )
    $srcProxyDir = Join-Path $srcRuntime "proxy"
    foreach ($achDll in $achCoreDlls) {
        $achPath = Join-Path $srcProxyDir $achDll
        if (-not (Test-Path $achPath)) {
            throw "Missing required compiled ach_core binary: $achPath (run ach_core\build_ach_core.ps1 first)."
        }
    }
    $missingOpenSrc = $openSourceProxyDlls | Where-Object { -not (Test-Path (Join-Path $srcProxyDir $_)) }
    if ($missingOpenSrc -and (Test-Path "C:\msys64\mingw32\bin\g++.exe")) {
        Write-Host "Building missing open-source proxy/sideload DLLs via native_proxy\build_proxies.ps1..." -ForegroundColor Yellow
        & (Join-Path $PSScriptRoot "native_proxy\build_proxies.ps1")
    }

    if ($m -eq "full") {
        # Full All-in-One: bundle all local loaders, LumaPlay x86/x64, R1/R2 proxies + version.dll side-load DLLs, README & manifest
        foreach ($reqDll in $openSourceProxyDlls) {
            $reqPath = Join-Path $srcProxyDir $reqDll
            if (-not (Test-Path $reqPath)) {
                throw "Missing required compiled proxy/sideload binary: $reqPath (run native_proxy\build_proxies.ps1 first)."
            }
        }
        $srcFiles = Get-ChildItem -Path $srcRuntime -Recurse -File | Where-Object {
            $_.Name -ne ".gitkeep" -and
            $_.Extension -notin @(".pdb", ".exp", ".lib", ".obj", ".ilk") -and
            $_.FullName.Substring($srcRuntime.Length) -notmatch '\\(build|tests)\\'
        }
        foreach ($f in $srcFiles) {
            $rel = $f.FullName.Substring($srcRuntime.Length).TrimStart("\")
            $target = Join-Path $dstRuntime $rel
            $targetParent = Split-Path -Path $target -Parent
            if (-not (Test-Path $targetParent)) {
                New-Item -ItemType Directory -Path $targetParent -Force | Out-Null
            }
            Copy-Item -Path $f.FullName -Destination $target -Force
        }

        $howTo = @"
Universal Ubisoft Achievements Hub v$AppVersion (Full All-in-One)
===========================================================

Quick Start (3 Steps):
1. Extract this entire folder anywhere writable (e.g. C:\Tools\Ubisoft_Ach_Hub), then run Ubisoft_Ach_Hub.exe.
2. In Quick Play, click "Browse Folder" -> select your game folder -> click "Auto-Detect" -> click "Setup & Play Now (Auto)".
3. Play & unlock achievements! Click "Check Game Log" to verify unlocks, or "Rollback Last Setup" to restore original files anytime.

Windows Defender / Antivirus Note:
If Windows Defender flags LumaPlay or a proxy DLL, add an exclusion for this folder (and your game folder), then re-extract if needed.
For troubleshooting, click "Export Bug Report" or "App Log" in the app header, or open logs\ubisoft_ach_hub.log.

System & Side-load Notes:
- UCRT Requirement: x64 native proxies target Universal CRT (built into Windows 10/11 automatically; Windows 7/8.1 require the Microsoft Universal CRT update).
- Side-load IAT Hook (version.dll): Hooking runs on a background thread right after DLL load, so very early calls before pass 1 (such as UPLAY_Startup) may occasionally be missed, while in-game achievement calls later in the session are reliably intercepted.
- Overlay Coexistence (Side-load): If another overlay re-hooks a Uplay IAT slot, Side-load preserves the original Uplay target and restores its own IAT slot (logged in uplay_ach_debug.log).
"@
    } else {
        # Clean Public Release: ONLY open-source metadata, R1/R2 proxies, and our dynamic x86 loader
        foreach ($meta in @("README.md", "manifest.json")) {
            $mf = Join-Path $srcRuntime $meta
            if (Test-Path $mf) {
                Copy-Item -Path $mf -Destination (Join-Path $dstRuntime $meta) -Force
            }
        }
        $srcProxy = Join-Path $srcRuntime "proxy"
        $dstProxy = Join-Path $dstRuntime "proxy"
        New-Item -ItemType Directory -Path $dstProxy -Force | Out-Null
        foreach ($achDll in $achCoreDlls) {
            $achSrcPath = Join-Path $srcProxy $achDll
            Copy-Item -Path $achSrcPath -Destination (Join-Path $dstProxy $achDll) -Force
        }
        foreach ($openSrcDll in $openSourceProxyDlls) {
            $dllSrcPath = Join-Path $srcProxy $openSrcDll
            if (Test-Path $dllSrcPath) {
                Copy-Item -Path $dllSrcPath -Destination (Join-Path $dstProxy $openSrcDll) -Force
            } else {
                throw "Missing required open-source proxy/sideload DLL for Public build: $dllSrcPath (run native_proxy\build_proxies.ps1 first)."
            }
        }
        $dynLoader = Join-Path $srcRuntime "loaders\r1_x86\uplay_r1_loader_dynamic_all.dll"
        $dstR1x86 = Join-Path $dstRuntime "loaders\r1_x86"
        New-Item -ItemType Directory -Path $dstR1x86 -Force | Out-Null
        if (Test-Path $dynLoader) {
            Copy-Item -Path $dynLoader -Destination (Join-Path $dstR1x86 "uplay_r1_loader_dynamic_all.dll") -Force
        }
        foreach ($emptySub in @("loaders\r1_x64", "loaders\r2_x86", "loaders\r2_x64")) {
            New-Item -ItemType Directory -Path (Join-Path $dstRuntime $emptySub) -Force | Out-Null
        }

        $howTo = @"
Universal Ubisoft Achievements Hub v$AppVersion (Open-Source Public Build)
====================================================================

Quick Start (3 Steps):
1. Extract this entire folder anywhere writable (e.g. C:\Tools\Ubisoft_Ach_Hub), then run Ubisoft_Ach_Hub.exe.
2. In Quick Play, click "Browse Folder" -> select your game folder -> click "Auto-Detect" -> click "Setup & Play Now (Auto)".
3. Play & unlock achievements! Click "Check Game Log" to verify unlocks, or "Rollback Last Setup" to restore original files anytime.

Note:
This Public build ships with ach_core, our open-source Light R1 & R2 Proxies and the version.dll Side-load IAT Hook. Quick Play picks ach_core first; it adds one DLL and leaves the game's Ubisoft loader untouched.
Optional LumaPlay / signed Ubisoft loaders can be placed inside runtime\ (see runtime\README.md).
If Windows Defender flags a proxy DLL, add an exclusion for this folder and your game folder.
Windows 11: Smart App Control blocks programs and DLLs without a signature, and ours have none yet. It has no exception for a single program, so the Hub cannot work while it is on.
For troubleshooting, click "Export Bug Report" or "App Log" in the app header, or open logs\ubisoft_ach_hub.log.

System & Side-load Notes:
- UCRT Requirement: x64 native proxies target Universal CRT (built into Windows 10/11 automatically; Windows 7/8.1 require the Microsoft Universal CRT update).
- Side-load IAT Hook (version.dll): Hooking runs on a background thread right after DLL load, so very early calls before pass 1 (such as UPLAY_Startup) may occasionally be missed, while in-game achievement calls later in the session are reliably intercepted.
- Overlay Coexistence (Side-load): If another overlay re-hooks a Uplay IAT slot, Side-load preserves the original Uplay target and restores its own IAT slot (logged in uplay_ach_debug.log).
"@
    }

    [System.IO.File]::WriteAllText((Join-Path $outDir "HOW_TO_USE.txt"), ($howTo -replace "`r`n", "`n" -replace "`n", "`r`n"), $utf8NoBom)

    # Compress with Python zipfile (fast, deterministic, clean top-level folder inside ZIP)
    $zipScript = @'
import sys, zipfile
from pathlib import Path

src_dir = Path(sys.argv[1]).resolve()
zip_file = Path(sys.argv[2]).resolve()
parent = src_dir.parent

with zipfile.ZipFile(zip_file, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for item in sorted(src_dir.rglob("*")):
        rel = item.relative_to(parent).as_posix()
        if item.is_dir():
            # Preserve empty directories (e.g., Public BYOB placeholders)
            if not any(item.iterdir()):
                zf.writestr(rel.rstrip("/") + "/", b"")
        elif item.is_file():
            zf.write(item, arcname=rel)
'@
    $zipScript | python - $outDir $zipPath
    if ($LASTEXITCODE -ne 0) {
        throw "ZIP packaging failed for mode='$m'."
    }

    $zipMb = [math]::Round((Get-Item $zipPath).Length / 1MB, 2)
    Write-Host "Packaged ($m): $zipPath ($zipMb MB)" -ForegroundColor Green
}

Write-Host "[4/4] Generating dist\SHA256SUMS.txt..." -ForegroundColor Cyan
$distDir = Join-Path $PSScriptRoot "dist"
$zips = Get-ChildItem -Path $distDir -Filter "Ubisoft_Ach_Hub_v${AppVersion}_*.zip" -File | Sort-Object Name
$lines = @()
foreach ($z in $zips) {
    $hash = (Get-FileHash -Path $z.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $lines += "$hash  $($z.Name)"
}
$sumsPath = Join-Path $distDir "SHA256SUMS.txt"
[System.IO.File]::WriteAllText($sumsPath, (($lines -join "`n") + "`n"), $utf8NoBom)
Write-Host "Wrote checksums: $sumsPath" -ForegroundColor Green
Get-Content $sumsPath
