<#
.SYNOPSIS
    Reproducible MSVC 2022 (/MT) build and dumpbin verification pipeline for Universal Ubisoft Achievement Proxy DLLs.

.DESCRIPTION
    Phase 2A Pilot: Compiles x86 and x64 R1 proxy DLLs (`uplay_r1_proxy32.dll` and `uplay_r1_proxy64.dll`)
    using static C/C++ runtime linking (`/MT`), embeds `VERSIONINFO` resources via `rc.exe`, routes all
    intermediate artifacts (`.obj`, `.res`, `.lib`, `.exp`) exclusively under `build\msvc_proxy_obj\<arch>\`,
    and verifies PE machine headers, zero external CRT dependencies, and 1:1 `.def` export parity via `dumpbin`.

.PARAMETER OutDir
    Destination directory for compiled DLLs (defaults to `..\runtime\proxy` relative to `native_proxy\`).

.PARAMETER Target
    Build target selector (defaults to `"r1"` for Phase 2A pilot).

.PARAMETER VerifyOnly
    Skip compilation/linking and run `dumpbin` verification + hash/size summary on existing output DLLs.
#>
param(
    [string]$OutDir = "..\runtime\proxy",
    [string]$Target = "r1",
    [switch]$VerifyOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
}
$RepoRoot = Split-Path -Parent $ScriptDir

if (-not $PSBoundParameters.ContainsKey("OutDir") -or [string]::IsNullOrWhiteSpace($OutDir)) {
    $ResolvedOutDir = [System.IO.Path]::GetFullPath((Join-Path $ScriptDir "..\runtime\proxy"))
} elseif ([System.IO.Path]::IsPathRooted($OutDir)) {
    $ResolvedOutDir = [System.IO.Path]::GetFullPath($OutDir)
} else {
    $ResolvedOutDir = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutDir))
}

function Resolve-VcVarsAll {
    $vswhereCandidates = @()
    if (${env:ProgramFiles(x86)}) {
        $vswhereCandidates += (Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe")
    }
    if ($env:ProgramFiles) {
        $vswhereCandidates += (Join-Path $env:ProgramFiles "Microsoft Visual Studio\Installer\vswhere.exe")
    }

    $installPath = $null
    foreach ($vw in $vswhereCandidates) {
        if (Test-Path -LiteralPath $vw) {
            $detected = & $vw -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
            if ($LASTEXITCODE -eq 0 -and $detected) {
                $first = ($detected | Select-Object -First 1).ToString().Trim()
                if ($first -and (Test-Path -LiteralPath $first)) {
                    $installPath = $first
                    break
                }
            }
        }
    }

    if (-not $installPath) {
        $fallback = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
        if (Test-Path -LiteralPath $fallback) {
            $installPath = $fallback
        }
    }

    if (-not $installPath) {
        throw "MSVC 2022 Build Tools / Visual Studio with VC.Tools.x86.x64 not found."
    }

    $vcvars = Join-Path $installPath "VC\Auxiliary\Build\vcvarsall.bat"
    if (-not (Test-Path -LiteralPath $vcvars)) {
        throw "vcvarsall.bat not found at: $vcvars"
    }
    return $vcvars
}

function Invoke-IsolatedVcCmd {
    param(
        [Parameter(Mandatory = $true)][string]$VcVarsAll,
        [Parameter(Mandatory = $true)][string]$VcArch,
        [Parameter(Mandatory = $true)][string]$WorkDir,
        [Parameter(Mandatory = $true)][string]$TempBatchDir,
        [Parameter(Mandatory = $true)][string]$StepLabel,
        [Parameter(Mandatory = $true)][string[]]$Commands
    )

    New-Item -ItemType Directory -Path $TempBatchDir -Force | Out-Null
    $batchFile = Join-Path $TempBatchDir ("_run_{0}_{1}.cmd" -f ($StepLabel -replace '[^A-Za-z0-9_]', '_'), $VcArch)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("@echo off")
    $lines.Add("setlocal")
    $lines.Add("chcp 65001 >nul") # the batch file is UTF-8: the checkout path may be non-ASCII
    # vcvarsall.bat prints a harmless "'vswhere.exe' is not recognized" line to stderr when the VS Installer
    # folder is not on PATH. Under $ErrorActionPreference = "Stop" + 2>&1, Windows PowerShell 5.1 turns that line
    # into a terminating error, so put the folder on PATH and judge the batch by its exit code only.
    $lines.Add('set "PATH=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer;%PATH%"')
    $lines.Add(("call ""{0}"" {1} >nul" -f $VcVarsAll, $VcArch))
    $lines.Add("if errorlevel 1 exit /b %errorlevel%")
    $lines.Add(("cd /d ""{0}""" -f $WorkDir))
    $lines.Add("if errorlevel 1 exit /b %errorlevel%")
    foreach ($cmd in $Commands) {
        $lines.Add($cmd)
        $lines.Add("if errorlevel 1 exit /b %errorlevel%")
    }
    $lines.Add("exit /b 0")

    [System.IO.File]::WriteAllLines($batchFile, $lines, (New-Object System.Text.UTF8Encoding($false)))
    $prevErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $output = & cmd.exe /d /c $batchFile 2>&1
        $exitCode = $LASTEXITCODE
        return [PSCustomObject]@{
            ExitCode = $exitCode
            Output   = @($output | ForEach-Object { $_.ToString() })
        }
    } finally {
        $ErrorActionPreference = $prevErrorAction
        if (Test-Path -LiteralPath $batchFile) {
            Remove-Item -LiteralPath $batchFile -Force -ErrorAction SilentlyContinue
        }
    }
}

function Read-DefExports {
    param([Parameter(Mandatory = $true)][string]$DefPath)

    if (-not (Test-Path -LiteralPath $DefPath)) {
        throw ".def file not found: $DefPath"
    }
    $map = [ordered]@{}
    foreach ($rawLine in [System.IO.File]::ReadAllLines($DefPath)) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith(";")) { continue }
        if ($line -match '^(?i)(EXPORTS|LIBRARY\b)') { continue }
        # Strip inline comment if any
        $semi = $line.IndexOf(';')
        if ($semi -ge 0) {
            $line = $line.Substring(0, $semi).Trim()
        }
        if (-not $line) { continue }

        if ($line -match '^(\S+)\s*=\s*(\S+)$') {
            $expName = $Matches[1]
            $fwdTarget = $Matches[2]
            $map[$expName] = $fwdTarget
        } elseif ($line -match '^(\S+)$') {
            $expName = $Matches[1]
            $map[$expName] = ""
        } else {
            throw "Unrecognized line in ${DefPath}: '$rawLine'"
        }
    }
    return $map
}

function Parse-DumpbinDependents {
    param([string[]]$Lines)

    $deps = New-Object System.Collections.Generic.List[string]
    $inSection = $false
    foreach ($raw in $Lines) {
        $trimmed = $raw.Trim()
        if ($trimmed -match '^Image has the following (?:delay load )?dependencies:$') {
            $inSection = $true
            continue
        }
        if ($inSection) {
            if ($trimmed -match '^Summary$' -or $trimmed -match '^Image has the following ') {
                if ($trimmed -match '^Summary$') {
                    $inSection = $false
                }
                continue
            }
            if (-not $trimmed) { continue }
            $deps.Add($trimmed)
        }
    }
    return @($deps)
}

function Parse-DumpbinExports {
    param([string[]]$Lines)

    $exports = [ordered]@{}
    $inTable = $false
    foreach ($raw in $Lines) {
        $trimmed = $raw.Trim()
        if (-not $inTable) {
            if ($trimmed -match '^ordinal\s+hint\s+RVA\s+name$') {
                $inTable = $true
            }
            continue
        }
        if (-not $trimmed) { continue }
        if ($trimmed -match '^Summary$') {
            break
        }
        if ($raw -match '^\s*(\d+)\s+([0-9A-Fa-f]+)\s+(?:([0-9A-Fa-f]{8})\s+)?(\S+)(?:\s+\(forwarded to ([^)]+)\))?\s*$') {
            $name = $Matches[4]
            $fwd = if ($Matches[5]) { $Matches[5].Trim() } else { "" }
            $exports[$name] = $fwd
        } else {
            throw "Unexpected line in dumpbin /exports table: '$raw'"
        }
    }
    return $exports
}

function New-ForwarderStubLibs {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$DefExports,
        [Parameter(Mandatory = $true)][string]$ObjDir,
        [Parameter(Mandatory = $true)][string]$LibMachine
    )

    $byModule = @{}
    foreach ($fwd in $DefExports.Values) {
        if (-not $fwd) { continue }
        $dot = $fwd.LastIndexOf('.')
        if ($dot -le 0) { continue }
        $modName = $fwd.Substring(0, $dot)
        $symName = $fwd.Substring($dot + 1)
        if (-not $byModule.ContainsKey($modName)) {
            $byModule[$modName] = New-Object System.Collections.Generic.List[string]
        }
        if (-not $byModule[$modName].Contains($symName)) {
            $byModule[$modName].Add($symName)
        }
    }

    $libCommands = New-Object System.Collections.Generic.List[string]
    $libPaths = New-Object System.Collections.Generic.List[string]
    foreach ($modName in ($byModule.Keys | Sort-Object)) {
        $stubDef = Join-Path $ObjDir ("_fwd_stub_{0}.def" -f $modName)
        $stubLib = Join-Path $ObjDir ("{0}.lib" -f $modName)
        $defLines = New-Object System.Collections.Generic.List[string]
        $defLines.Add(("LIBRARY {0}" -f $modName))
        $defLines.Add("EXPORTS")
        foreach ($sym in $byModule[$modName]) {
            $defLines.Add(("    {0}" -f $sym))
        }
        [System.IO.File]::WriteAllLines($stubDef, $defLines, [System.Text.Encoding]::ASCII)
        $libCommands.Add(('lib.exe /nologo /MACHINE:{0} "/DEF:{1}" "/OUT:{2}"' -f $LibMachine, $stubDef, $stubLib))
        $libPaths.Add($stubLib)
    }

    return [PSCustomObject]@{
        Commands = @($libCommands)
        LibPaths = @($libPaths)
    }
}

function Split-MarkedSections {
    param([string[]]$Lines)

    $sections = @{}
    $current = ""
    foreach ($ln in $Lines) {
        if ($ln -match '^===SECTION:([A-Z_]+)===$') {
            $current = $Matches[1]
            $sections[$current] = New-Object System.Collections.Generic.List[string]
            continue
        }
        if ($current -and $sections.ContainsKey($current)) {
            $sections[$current].Add($ln)
        }
    }
    return $sections
}

function Assert-NoStrayIntermediates {
    param([string[]]$ProtectedDirs)

    $forbiddenExts = @(".obj", ".res", ".lib", ".exp", ".pdb", ".ilk")
    foreach ($dir in $ProtectedDirs) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $strays = @(
            Get-ChildItem -LiteralPath $dir -File |
                Where-Object { $forbiddenExts -contains $_.Extension.ToLowerInvariant() }
        )
        if ($strays.Count -gt 0) {
            $names = ($strays | ForEach-Object { $_.FullName }) -join ", "
            throw "Stray intermediate artifact(s) detected outside build\msvc_proxy_obj: $names"
        }
    }
}

$TargetKey = $Target.Trim().ToLowerInvariant()
if ($TargetKey -ne "r1") {
    throw "Unsupported -Target '$Target' in Phase 2A pilot (supported: 'r1')."
}

$BuildMatrix = @(
    [PSCustomObject]@{
        Arch            = "x86"
        VcArch          = "x86"
        LibMachine      = "X86"
        ExpectedMachine = "14C"
        SourceRel       = "native_proxy\uplay_r1_proxy.cpp"
        RcRel           = "native_proxy\proxy_version.rc"
        DefRel          = "native_proxy\uplay_r1_proxy32.def"
        ObjBase         = "uplay_r1_proxy"
        DllName         = "uplay_r1_proxy32.dll"
        LibName         = "uplay_r1_proxy32.lib"
        FileDescription = "Universal Ubisoft Achievements R1 Proxy (x86)"
        ExtraLinkFlags  = ""
        AllowedOsDlls   = @("KERNEL32.dll", "SHELL32.dll")
    },
    [PSCustomObject]@{
        Arch            = "x64"
        VcArch          = "x64"
        LibMachine      = "X64"
        ExpectedMachine = "8664"
        SourceRel       = "native_proxy\uplay_r1_proxy.cpp"
        RcRel           = "native_proxy\proxy_version.rc"
        DefRel          = "native_proxy\uplay_r1_proxy64.def"
        ObjBase         = "uplay_r1_proxy"
        DllName         = "uplay_r1_proxy64.dll"
        LibName         = "uplay_r1_proxy64.lib"
        FileDescription = "Universal Ubisoft Achievements R1 Proxy (x64)"
        ExtraLinkFlags  = "/HIGHENTROPYVA"
        AllowedOsDlls   = @("KERNEL32.dll", "SHELL32.dll")
    }
)

$DisallowedDepRegex = '^(?i)(vcruntime|msvcp|msvcr|ucrtbase|api-ms-win-crt-|libgcc|libstdc\+\+|libwinpthread)'

$VcVarsAll = Resolve-VcVarsAll
Write-Host "MSVC environment : $VcVarsAll" -ForegroundColor Cyan
Write-Host "Repository root  : $RepoRoot" -ForegroundColor Cyan
Write-Host "Output directory : $ResolvedOutDir" -ForegroundColor Cyan
Write-Host "Target           : $TargetKey (VerifyOnly=$VerifyOnly)" -ForegroundColor Cyan

New-Item -ItemType Directory -Path $ResolvedOutDir -Force | Out-Null

$SummaryRows = New-Object System.Collections.Generic.List[object]

foreach ($item in $BuildMatrix) {
    $objDir = Join-Path $RepoRoot ("build\msvc_proxy_obj\{0}" -f $item.Arch)
    New-Item -ItemType Directory -Path $objDir -Force | Out-Null

    $outDll = Join-Path $ResolvedOutDir $item.DllName
    $resPath = Join-Path $objDir ("{0}.res" -f $item.ObjBase)
    $objPath = Join-Path $objDir ("{0}.obj" -f $item.ObjBase)
    $libPath = Join-Path $objDir $item.LibName
    $defFull = Join-Path $RepoRoot $item.DefRel
    $expectedExports = Read-DefExports -DefPath $defFull

    if (-not $VerifyOnly) {
        Write-Host ("`n=== Building {0} ({1}) ===" -f $item.DllName, $item.Arch) -ForegroundColor Cyan

        # MSVC link.exe/lib.exe resolves .def forwarders (Name = orig_mod.Target) against a stub import .lib
        # at link time without adding orig_mod.dll to the PE static import table (/dependents).
        $fwdStubs = New-ForwarderStubLibs -DefExports $expectedExports -ObjDir $objDir -LibMachine $item.LibMachine
        $fwdLibArgs = ""
        if ($fwdStubs.LibPaths.Count -gt 0) {
            $fwdLibArgs = " " + (($fwdStubs.LibPaths | ForEach-Object { '"{0}"' -f $_ }) -join " ")
        }

        $rcCmd = (
            'rc.exe /nologo "/DVER_FILE_DESCRIPTION=\"{0}\"" "/DVER_INTERNAL_NAME=\"{1}\"" "/DVER_ORIGINAL_FILENAME=\"{1}\"" /fo "{2}" "{3}"' -f
            $item.FileDescription,
            $item.DllName,
            $resPath,
            $item.RcRel
        )
        # /Brepro + /pathmap: same source and toolchain give byte-identical DLLs from any checkout folder.
        $clCmd = (
            'cl.exe /nologo /c /Brepro /experimental:deterministic "/pathmap:{2}=." /O2 /MT /std:c++17 /EHsc /W4 /DWIN32_LEAN_AND_MEAN /DNOMINMAX "/Fo{0}" "{1}"' -f
            $objPath,
            $item.SourceRel,
            $RepoRoot
        )
        $extraFlags = if ($item.ExtraLinkFlags) { " " + $item.ExtraLinkFlags } else { "" }
        $linkCmd = (
            'link.exe /nologo /Brepro /DLL "/DEF:{0}" /OPT:REF /OPT:NOICF /DYNAMICBASE /NXCOMPAT{1} "/IMPLIB:{2}" "/OUT:{3}" "{4}" "{5}"{6} kernel32.lib shell32.lib' -f
            $item.DefRel,
            $extraFlags,
            $libPath,
            $outDll,
            $objPath,
            $resPath,
            $fwdLibArgs
        )

        $allBuildCmds = @()
        $allBuildCmds += $fwdStubs.Commands
        $allBuildCmds += @($rcCmd, $clCmd, $linkCmd)

        $buildRes = Invoke-IsolatedVcCmd `
            -VcVarsAll $VcVarsAll `
            -VcArch $item.VcArch `
            -WorkDir $RepoRoot `
            -TempBatchDir $objDir `
            -StepLabel ("build_{0}" -f $item.ObjBase) `
            -Commands $allBuildCmds

        foreach ($ln in $buildRes.Output) {
            if ($ln.Trim()) {
                Write-Host ("  " + $ln)
            }
        }
        if ($buildRes.ExitCode -ne 0) {
            throw ("MSVC build failed for {0} (exit code {1})." -f $item.DllName, $buildRes.ExitCode)
        }
        $lnk4197 = @($buildRes.Output | Where-Object { $_ -match 'LNK4197' })
        if ($lnk4197.Count -gt 0) {
            throw ("LNK4197 duplicate export warning detected while linking {0}." -f $item.DllName)
        }
    }

    if (-not (Test-Path -LiteralPath $outDll)) {
        throw ("Expected output DLL does not exist: {0}" -f $outDll)
    }

    Write-Host ("`n=== Verifying {0} ({1}) via dumpbin ===" -f $item.DllName, $item.Arch) -ForegroundColor Cyan

    $verifyCmds = @(
        "echo ===SECTION:HEADERS===",
        ('dumpbin.exe /nologo /headers "{0}"' -f $outDll),
        "echo ===SECTION:DEPENDENTS===",
        ('dumpbin.exe /nologo /dependents "{0}"' -f $outDll),
        "echo ===SECTION:EXPORTS===",
        ('dumpbin.exe /nologo /exports "{0}"' -f $outDll)
    )
    $verifyRes = Invoke-IsolatedVcCmd `
        -VcVarsAll $VcVarsAll `
        -VcArch $item.VcArch `
        -WorkDir $RepoRoot `
        -TempBatchDir $objDir `
        -StepLabel ("verify_{0}" -f $item.ObjBase) `
        -Commands $verifyCmds
    if ($verifyRes.ExitCode -ne 0) {
        throw ("dumpbin verification failed for {0} (exit code {1})." -f $item.DllName, $verifyRes.ExitCode)
    }

    $sections = Split-MarkedSections -Lines $verifyRes.Output
    $hdrJoined = (@($sections["HEADERS"]) -join "`n")
    if ($hdrJoined -notmatch ("(?mi)^\s*{0}\s+machine\b" -f [regex]::Escape($item.ExpectedMachine))) {
        throw ("Machine architecture mismatch in {0}: expected {1}." -f $item.DllName, $item.ExpectedMachine)
    }
    if ($hdrJoined -notmatch '(?mi)^\s*DLL\s*$') {
        throw ("PE header characteristics for {0} missing DLL flag." -f $item.DllName)
    }
    if ($item.Arch -eq "x64" -and $hdrJoined -notmatch '(?mi)High Entropy Virtual Addresses') {
        throw ("x64 DLL {0} missing /HIGHENTROPYVA characteristic." -f $item.DllName)
    }

    $dependents = Parse-DumpbinDependents -Lines @($sections["DEPENDENTS"])
    if ($dependents.Count -eq 0) {
        throw ("Failed to parse any dependents from dumpbin /dependents for {0}." -f $item.DllName)
    }
    $allowedLower = @($item.AllowedOsDlls | ForEach-Object { $_.ToLowerInvariant() })
    foreach ($dep in $dependents) {
        if ($dep -match $DisallowedDepRegex) {
            throw ("Disallowed runtime dependency '{0}' found in {1}!" -f $dep, $item.DllName)
        }
        if ($allowedLower -notcontains $dep.ToLowerInvariant()) {
            throw ("Unexpected non-allowlisted dependency '{0}' found in {1} (allowed: {2})." -f $dep, $item.DllName, ($item.AllowedOsDlls -join ", "))
        }
    }

    $actualExports = Parse-DumpbinExports -Lines @($sections["EXPORTS"])

    $decorated = @($actualExports.Keys | Where-Object { $_ -like "*@*" })
    if ($decorated.Count -gt 0) {
        throw ("Decorated (@) export(s) detected in {0}: {1}" -f $item.DllName, ($decorated -join ", "))
    }

    $missingExports = @($expectedExports.Keys | Where-Object { -not $actualExports.Contains($_) })
    $extraExports = @($actualExports.Keys | Where-Object { -not $expectedExports.Contains($_) })
    if ($missingExports.Count -gt 0 -or $extraExports.Count -gt 0 -or $actualExports.Count -ne $expectedExports.Count) {
        throw (
            "Export table mismatch vs {0} in {1} (expected={2}, actual={3}, missing=[{4}], extra=[{5}])." -f
            $item.DefRel,
            $item.DllName,
            $expectedExports.Count,
            $actualExports.Count,
            ($missingExports -join ", "),
            ($extraExports -join ", ")
        )
    }

    foreach ($expKey in $expectedExports.Keys) {
        $expFwd = $expectedExports[$expKey]
        $actFwd = $actualExports[$expKey]
        if ($expFwd -ne $actFwd) {
            throw (
                "Export forwarder mismatch on '{0}' in {1}: expected '{2}', actual '{3}'." -f
                $expKey, $item.DllName, $expFwd, $actFwd
            )
        }
    }

    $forwardedCount = @($actualExports.Values | Where-Object { $_ -ne "" }).Count
    $directCount = $actualExports.Count - $forwardedCount
    $fileInfo = Get-Item -LiteralPath $outDll
    $sha256 = (Get-FileHash -LiteralPath $outDll -Algorithm SHA256).Hash.ToLowerInvariant()

    Write-Host ("  Machine     : {0} ({1}) [OK]" -f $item.ExpectedMachine, $item.Arch) -ForegroundColor Green
    Write-Host ("  Dependents  : {0} [OK]" -f ($dependents -join ", ")) -ForegroundColor Green
    Write-Host ("  Exports     : {0} total ({1} direct, {2} forwarded, 0 '@' decorated) [OK]" -f $actualExports.Count, $directCount, $forwardedCount) -ForegroundColor Green
    Write-Host ("  Size        : {0} bytes" -f $fileInfo.Length)
    Write-Host ("  SHA-256     : {0}" -f $sha256)

    $SummaryRows.Add([PSCustomObject]@{
        Name           = $item.DllName
        Arch           = $item.Arch
        Machine        = $item.ExpectedMachine
        SizeBytes      = $fileInfo.Length
        SHA256         = $sha256
        Dependents     = ($dependents -join ", ")
        TotalExports   = $actualExports.Count
        DirectExports  = $directCount
        ForwardExports = $forwardedCount
    })
}

Assert-NoStrayIntermediates -ProtectedDirs @($ScriptDir, $ResolvedOutDir)

Write-Host "`n=== Phase 2A MSVC /MT Build & Verification Summary ===" -ForegroundColor Green
foreach ($row in $SummaryRows) {
    Write-Host (
        "  {0,-22} | {1} ({2}) | {3,7} B | Exports={4} ({5} direct + {6} fwd) | Deps=[{7}] | SHA256={8}" -f
        $row.Name,
        $row.Arch,
        $row.Machine,
        $row.SizeBytes,
        $row.TotalExports,
        $row.DirectExports,
        $row.ForwardExports,
        $row.Dependents,
        $row.SHA256
    )
}
exit 0
