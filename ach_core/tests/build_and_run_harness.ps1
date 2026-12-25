<#
.SYNOPSIS
    Builds and executes both 32-bit (x86) and 64-bit (x64) native ach_core simulation harnesses.

.DESCRIPTION
    Compiles mock R1/R2 loader & core DLLs (including MASM byte-exact 3-byte hotpatchable & unpadded stubs
    and COMDAT-aliased exports), a companion engine DLL using Static IAT + `/DELAYLOAD` (`IMAGE_DELAYLOAD_DESCRIPTOR`),
    and the native verification runner for both x86 and x64. Executes each architecture in both crash-safe
    process-exit mode (`lpvReserved != nullptr`) and explicit `FreeLibrary` mode (`lpvReserved == nullptr`).
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$TestsDir = $PSScriptRoot
if (-not $TestsDir) {
    $TestsDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
}
$AchCoreDir = Split-Path -Parent $TestsDir
$RepoRoot = Split-Path -Parent $AchCoreDir

# Ensure ach_core32.dll and ach_core64.dll are up to date first
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $AchCoreDir "build_ach_core.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "build_ach_core.ps1 failed."
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$installPath = $null
if (Test-Path -LiteralPath $vswhere) {
    $installPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1).ToString().Trim()
}
if (-not $installPath) {
    $installPath = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
}
$VcVarsAll = Join-Path $installPath "VC\Auxiliary\Build\vcvarsall.bat"

function Invoke-VcBuildBatch {
    param(
        [string]$VcArch,
        [string]$WorkDir,
        [string]$BatchDir,
        [string[]]$Cmds
    )
    New-Item -ItemType Directory -Path $BatchDir -Force | Out-Null
    $cmdPath = Join-Path $BatchDir "_harness_build_$VcArch.cmd"
    $lines = @(
        "@echo off",
        "setlocal",
        "chcp 65001 >nul",
        # See Invoke-IsolatedVcCmd in build_ach_core.ps1: avoids a harmless vswhere.exe stderr line.
        'set "PATH=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer;%PATH%"',
        "call `"$VcVarsAll`" $VcArch >nul",
        "if errorlevel 1 exit /b %errorlevel%",
        "cd /d `"$WorkDir`"",
        "if errorlevel 1 exit /b %errorlevel%"
    )
    foreach ($c in $Cmds) {
        $lines += $c
        $lines += "if errorlevel 1 exit /b %errorlevel%"
    }
    $lines += "exit /b 0"
    [System.IO.File]::WriteAllLines($cmdPath, $lines, (New-Object System.Text.UTF8Encoding($false)))
    $prevErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $out = & cmd.exe /d /c $cmdPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            $out | ForEach-Object { Write-Host $_ -ForegroundColor Red }
            throw "Harness build failed for $VcArch (exit code $LASTEXITCODE)"
        }
    } finally {
        $ErrorActionPreference = $prevErrorAction
        Remove-Item -LiteralPath $cmdPath -Force -ErrorAction SilentlyContinue
    }
}

$Matrix = @(
    [PSCustomObject]@{
        Arch          = "x86"
        VcArch        = "x86"
        AsmTool       = "ml.exe /nologo /c /safeseh"
        AsmSrc        = "ach_core\tests\mock_stubs_x86.asm"
        AchCoreDll    = "runtime\proxy\ach_core32.dll"
        R1CoreDll     = "uplay_r1.dll"
        R1LoaderDll   = "uplay_r1_loader.dll"
        R2CoreDll     = "upc_r2.dll"
        R2LoaderDll   = "upc_r2_loader.dll"
        CompanionDll  = "FC3_d3d11.dll"
        HarnessExe    = "ach_core_harness32.exe"
    },
    [PSCustomObject]@{
        Arch          = "x64"
        VcArch        = "x64"
        AsmTool       = "ml64.exe /nologo /c"
        AsmSrc        = "ach_core\tests\mock_stubs_x64.asm"
        AchCoreDll    = "runtime\proxy\ach_core64.dll"
        R1CoreDll     = "uplay_r164.dll"
        R1LoaderDll   = "uplay_r1_loader64.dll"
        R2CoreDll     = "upc_r264.dll"
        R2LoaderDll   = "upc_r2_loader64.dll"
        CompanionDll  = "FC_m64d3d12.dll"
        HarnessExe    = "ach_core_harness64.exe"
    }
)

foreach ($m in $Matrix) {
    Write-Host "`n=== Compiling & Running $($m.Arch) Simulation Harness ===" -ForegroundColor Cyan
    $sandbox = Join-Path $RepoRoot ("build\ach_core_harness\{0}" -f $m.Arch)
    if (Test-Path -LiteralPath $sandbox) {
        Remove-Item -LiteralPath $sandbox -Recurse -Force
    }
    $objDir = Join-Path $sandbox "obj"
    New-Item -ItemType Directory -Path $objDir -Force | Out-Null

    $asmObj   = Join-Path $objDir "mock_stubs.obj"
    $r1CorObj = Join-Path $objDir "mock_r1_core.obj"
    $r1LdrObj = Join-Path $objDir "mock_r1_loader.obj"
    $r2CorObj = Join-Path $objDir "mock_r2_core.obj"
    $r2LdrObj = Join-Path $objDir "mock_r2_loader.obj"
    $compObj  = Join-Path $objDir "mock_companion.obj"
    $mainObj  = Join-Path $objDir "test_harness_main.obj"
    $hookObj  = Join-Path $objDir "test_hook_engine.obj"
    $hookExe  = Join-Path $sandbox "test_hook_engine.exe"
    $saveObj  = Join-Path $objDir "test_save_writer.obj"
    $saveExe  = Join-Path $sandbox "test_save_writer.exe"

    $r1LdrLib = Join-Path $objDir "r1_loader.lib"
    $r2LdrLib = Join-Path $objDir "r2_loader.lib"
    $compLib  = Join-Path $objDir "companion.lib"

    $cmds = @(
        ('{0} /Fo"{1}" "{2}"' -f $m.AsmTool, $asmObj, $m.AsmSrc),
        ('cl.exe /nologo /c /O2 /MT /std:c++17 /EHsc /W4 /Fo"{0}" "ach_core\tests\mock_r1_core.cpp"' -f $r1CorObj),
        ('link.exe /nologo /DLL /OUT:"{0}" /IMPLIB:"{1}\r1_core.lib" "{2}" kernel32.lib user32.lib' -f (Join-Path $sandbox $m.R1CoreDll), $objDir, $r1CorObj),

        ('cl.exe /nologo /c /O2 /MT /std:c++17 /EHsc /W4 /Fo"{0}" "ach_core\tests\mock_r1_loader.cpp"' -f $r1LdrObj),
        ('link.exe /nologo /DLL /OPT:NOICF /DEF:"ach_core\tests\mock_r1_loader.def" /IMPLIB:"{0}" /OUT:"{1}" "{2}" "{3}" kernel32.lib user32.lib' -f $r1LdrLib, (Join-Path $sandbox $m.R1LoaderDll), $r1LdrObj, $asmObj),

        ('cl.exe /nologo /c /O2 /MT /std:c++17 /EHsc /W4 /Fo"{0}" "ach_core\tests\mock_r2_core.cpp"' -f $r2CorObj),
        ('link.exe /nologo /DLL /OUT:"{0}" /IMPLIB:"{1}\r2_core.lib" "{2}" kernel32.lib user32.lib' -f (Join-Path $sandbox $m.R2CoreDll), $objDir, $r2CorObj),

        ('cl.exe /nologo /c /O2 /MT /std:c++17 /EHsc /W4 /Fo"{0}" "ach_core\tests\mock_r2_loader.cpp"' -f $r2LdrObj),
        ('link.exe /nologo /DLL /OPT:NOICF /DEF:"ach_core\tests\mock_r2_loader.def" /IMPLIB:"{0}" /OUT:"{1}" "{2}" "{3}" kernel32.lib user32.lib' -f $r2LdrLib, (Join-Path $sandbox $m.R2LoaderDll), $r2LdrObj, $asmObj),

        ('cl.exe /nologo /c /O2 /MT /std:c++17 /EHsc /W4 /Fo"{0}" "ach_core\tests\mock_companion_engine.cpp"' -f $compObj),
        ('link.exe /nologo /DLL /IMPLIB:"{0}" /OUT:"{1}" "{2}" "{3}" "{4}" /DELAYLOAD:{5} delayimp.lib kernel32.lib' -f $compLib, (Join-Path $sandbox $m.CompanionDll), $compObj, $r1LdrLib, $r2LdrLib, $m.R2LoaderDll),

        ('cl.exe /nologo /c /O2 /MT /std:c++17 /EHsc /W4 /Fo"{0}" "ach_core\tests\test_harness_main.cpp"' -f $mainObj),
        ('link.exe /nologo /OUT:"{0}" "{1}" kernel32.lib' -f (Join-Path $sandbox $m.HarnessExe), $mainObj),

        ('cl.exe /nologo /c /O2 /MT /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX /Fo"{0}" "ach_core\tests\test_hook_engine.cpp"' -f $hookObj),
        ('link.exe /nologo /OUT:"{0}" "{1}" kernel32.lib' -f $hookExe, $hookObj),

        ('cl.exe /nologo /c /O2 /MT /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX /Fo"{0}" "ach_core\tests\test_save_writer.cpp"' -f $saveObj),
        ('link.exe /nologo /OUT:"{0}" "{1}" kernel32.lib shell32.lib' -f $saveExe, $saveObj)
    )

    # DLLs that are loaded after ach_core has started: `forward` and `packed` hold different loaders with the same name.
    $late = Join-Path $sandbox "late"
    $mock = 'cl.exe /nologo /LD /O2 /MT /W4 /WX /DPART_{0} /Fo"{1}\late_{0}.obj" /Fe"{2}" "ach_core\tests\mock_late_dlls.cpp" {3}'
    foreach ($kind in @("forward", "packed")) {
        $dir = Join-Path $late $kind
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $loader = Join-Path $dir $m.R1LoaderDll
        if ($kind -eq "forward") {
            $cmds += ($mock -f "CORE", $objDir, (Join-Path $dir $m.R1CoreDll), "")
            $cmds += ($mock -f "FORWARDER", $objDir, $loader, "")
            $cmds += ($mock -f "BLOCKER", $objDir, (Join-Path $dir "blocker.dll"), "")
            # An import library with the plain names, because a forwarder has no code of its own.
            $lib = Join-Path $objDir "forward_loader.lib"
            $def = Join-Path $objDir "forward_loader.def"
            [System.IO.File]::WriteAllLines($def, @("LIBRARY $($m.R1LoaderDll)", "EXPORTS", "UPLAY_ACH_EarnAchievement"))
            $cmds += ('lib.exe /nologo /machine:{0} /def:"{1}" /out:"{2}"' -f $m.Arch, $def, $lib)
        } else {
            $cmds += ($mock -f "PACKED", $objDir, $loader, "")
            $lib = [System.IO.Path]::ChangeExtension($loader, ".lib")
        }
        $cmds += ($mock -f "ENGINE", $objDir, (Join-Path $dir "engine.dll"), "/link `"$lib`"")
        $cmds += ('cl.exe /nologo /O2 /MT /W4 /WX /EHsc /D_CRT_SECURE_NO_WARNINGS /Fo"{0}\test_late_loading.obj" /Fe"{1}\test_late_loading.exe" "ach_core\tests\test_late_loading.cpp" user32.lib' -f $objDir, $dir)
    }

    Invoke-VcBuildBatch -VcArch $m.VcArch -WorkDir $RepoRoot -BatchDir $objDir -Cmds $cmds

    # White-box hook installer tests (callers racing the install, checked patch writes).
    # The exe name must not contain "install"/"setup"/"update"/"patch": Windows would demand elevation for the
    # x86 build and it would never run. The final PASSED line is required so that cannot go unnoticed.
    $hookOut = @(& $hookExe)
    $hookExit = $LASTEXITCODE
    $hookOut | ForEach-Object { Write-Host $_ }
    if ($hookExit -ne 0 -or -not ($hookOut -match '^HOOK INSTALL TESTS PASSED')) {
        throw "test_hook_engine.exe failed or did not run for $($m.Arch) (exit code $hookExit)"
    }

    # achievements.json writer tests. tests/test_v130_direct_save.py also runs this exe against the Hub writer.
    $saveOut = @(& $saveExe (Join-Path $sandbox "save_writer"))
    $saveExit = $LASTEXITCODE
    $saveOut | ForEach-Object { Write-Host $_ }
    if ($saveExit -ne 0 -or -not ($saveOut -match '^SAVE WRITER TESTS PASSED')) {
        throw "test_save_writer.exe failed or did not run for $($m.Arch) (exit code $saveExit)"
    }

    # A hang or crash depends on timing, so every case runs several times.
    $r1Core = Join-Path $late "forward\$($m.R1CoreDll)"
    Copy-Item -LiteralPath $r1Core -Destination (Join-Path $late ("forward\" + $m.R1LoaderDll.Replace("uplay_", "upc_")))
    New-Item -ItemType Directory -Path (Join-Path $late "forward\copy") -Force | Out-Null
    Copy-Item -LiteralPath $r1Core -Destination (Join-Path $late "forward\copy\$($m.R1LoaderDll)")
    $lateRuns = @()
    foreach ($kind in @("forward", "packed")) {
        $dir = Join-Path $late $kind
        Copy-Item -LiteralPath (Join-Path $RepoRoot $m.AchCoreDll) -Destination (Join-Path $dir "version.dll")
        Copy-Item -LiteralPath $r1Core -Destination (Join-Path $dir "plugin.dll")
        foreach ($i in 1..4) { $lateRuns += , @($dir, @("engine")); $lateRuns += , @($dir, @("direct")) }
    }
    foreach ($ms in @(0, 5, 10, 20, 30, 45, 60, 90)) { $lateRuns += , @((Join-Path $late "forward"), @("startup", "$ms")) }
    foreach ($i in 1..2) { $lateRuns += , @((Join-Path $late "forward"), @("slot")); $lateRuns += , @((Join-Path $late "forward"), @("both")) }
    foreach ($run in $lateRuns) {
        $runArgs = $run[1]
        $lateOut = @(& (Join-Path $run[0] "test_late_loading.exe") @runArgs)
        if ($LASTEXITCODE -ne 0) {
            throw "Late loading test '$(Split-Path $run[0] -Leaf) $runArgs' failed for $($m.Arch): exit code $LASTEXITCODE (88 = hung) $lateOut"
        }
    }
    Write-Host "LATE LOADING TESTS PASSED ($($m.Arch), $($lateRuns.Count) runs)"

    # Stage ach_core as `version.dll` + isolated `ach_core.ini` inside sandbox
    Copy-Item -LiteralPath (Join-Path $RepoRoot $m.AchCoreDll) -Destination (Join-Path $sandbox "version.dll") -Force

    $gseOutDir = Join-Path $sandbox "gse_out"
    $appdataMock = Join-Path $sandbox "appdata_roaming"
    New-Item -ItemType Directory -Path $gseOutDir -Force | Out-Null
    New-Item -ItemType Directory -Path $appdataMock -Force | Out-Null

    $iniText = @(
        "[Settings]",
        "SteamAppId=2369390",
        "KeyPrefix=ACH_PREFIX_",
        "WriteGSE=1",
        "WriteGoldberg=0",
        "CustomJsonDir=$gseOutDir",
        "DebugLog=1",
        "",
        "[Map]",
        "101=ACH_MAPPED_101",
        "201=ACH_MAPPED_201",
        "",
        "[ActionMap]",
        "ACT_FIRST_BLOOD=ACH_FROM_ACTION_1"
    ) -join "`r`n"
    [System.IO.File]::WriteAllText((Join-Path $sandbox "ach_core.ini"), $iniText, [System.Text.Encoding]::UTF8)

    $prevAppData = $env:APPDATA
    try {
        $env:APPDATA = $appdataMock
        $exePath = Join-Path $sandbox $m.HarnessExe

        # Run 1: Crash-safe process exit mode (DLL_PROCESS_DETACH with lpvReserved != nullptr)
        & $exePath
        if ($LASTEXITCODE -ne 0) {
            throw "$($m.HarnessExe) failed in crash-safe exit mode (exit code $LASTEXITCODE)"
        }

        # Verify canonical %APPDATA%\GSE Saves\2369390\achievements.json was ALSO written, and Goldberg mirror was NOT written
        $canonicalGseFile = Join-Path $appdataMock "GSE Saves\2369390\achievements.json"
        $goldbergMirrorFile = Join-Path $appdataMock "Goldberg SteamEmu Saves\2369390\achievements.json"
        if (-not (Test-Path -LiteralPath $canonicalGseFile)) {
            throw "Canonical GSE Saves file missing: $canonicalGseFile"
        }
        if (Test-Path -LiteralPath $goldbergMirrorFile) {
            throw "Save Isolation violation: Goldberg mirror was created despite WriteGoldberg=0!"
        }
        Write-Host "[PASS][$($m.Arch)] Canonical GSE Saves written & Save Isolation (WriteGoldberg=0) verified" -ForegroundColor Green

        # Reset output files before Run 2
        Remove-Item -LiteralPath (Join-Path $gseOutDir "achievements.json") -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $canonicalGseFile -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $sandbox "ach_core_events.jsonl") -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $sandbox "ach_core_actions.jsonl") -Force -ErrorAction SilentlyContinue

        # Run 2: Explicit FreeLibrary mode (DLL_PROCESS_DETACH with lpvReserved == nullptr)
        & $exePath --explicit-unload
        if ($LASTEXITCODE -ne 0) {
            throw "$($m.HarnessExe) failed in --explicit-unload mode (exit code $LASTEXITCODE)"
        }
    } finally {
        $env:APPDATA = $prevAppData
    }
}

Write-Host "`n=== ALL x86 & x64 ach_core HARNESS TESTS PASSED ===" -ForegroundColor Green
exit 0
