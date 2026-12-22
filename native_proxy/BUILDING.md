# Building the native DLLs from source

Every native DLL the Hub uses can be built from this repository. The build scripts produce
**byte-identical output** for the same source and the same toolchain version, from any folder, so you
can compare your SHA-256 with the reference tables below.

| Script | Toolchain | Output |
|---|---|---|
| `native_proxy\build_proxies.ps1` | MinGW-w64 (MSYS2) | 6 DLLs: R1 and R2 proxies and the `version.dll` side-load, x86 + x64. **These ship in the Public release.** |
| `native_proxy\build_proxies_msvc.ps1` | MSVC 2022 | R1 proxies only, x86 + x64 (alternative build with version info) |
| `ach_core\build_ach_core.ps1` | MSVC 2022 | `ach_core32.dll`, `ach_core64.dll` |

All scripts write to `runtime\proxy\` unless you pass `-OutDir`. DLLs are never committed to Git.
The two proxy scripts use the same names for the R1 DLLs, so give each its own `-OutDir` if you want both.

## 1. Proxies with MinGW-w64 (recommended)

1. Install [MSYS2](https://www.msys2.org/) in `C:\msys64`, then in an MSYS2 shell:

   ```bash
   pacman -S --needed mingw-w64-i686-gcc mingw-w64-ucrt-x86_64-gcc
   ```

2. From the repository root, in PowerShell:

   ```powershell
   .\native_proxy\build_proxies.ps1
   ```

   MSYS2 somewhere else: add `-MsysRoot "D:\msys64"`. If `ucrt64` is missing the script falls back to
   `mingw64`, which works but gives different hashes.

The script ends with the size and SHA-256 of each DLL.

## 2. MSVC builds

Install Visual Studio 2022 or its Build Tools with **MSVC x64/x86 build tools** and a **Windows SDK**.
A normal PowerShell window is enough; the scripts find the compiler themselves.

```powershell
.\native_proxy\build_proxies_msvc.ps1 -OutDir .\build\msvc_out
.\ach_core\build_ach_core.ps1
```

Both scripts check the result with `dumpbin`: architecture, no external C/C++ runtime, and an export
table that matches the `.def` file. Add `-VerifyOnly` to check existing DLLs without building.

## 3. Reference hashes

A different compiler version gives different hashes for the same source. That is expected and does not
mean the DLL is wrong.

**MinGW-w64:** GCC 16.2.0 (Rev7, MSYS2), `mingw32` for x86 and `ucrt64` for x64.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `uplay_r1_proxy32.dll` | 1,391,104 | `46b32c9d4097d49c8988d7161978775d2c16dc8d43a2c6c5bdd6c96195636098` |
| `uplay_r1_proxy64.dll` | 1,228,288 | `c0b11a73b6d584f7f1609ebba850139f8ff175b46c533d75ae00c357ccb53d1d` |
| `uplay_r1_sideload32.dll` | 1,387,008 | `c14249e33f15e62c963674bb8572dc21bf3049fbe23a8a07579ab67d92b2b78a` |
| `uplay_r1_sideload64.dll` | 1,223,680 | `379d356f3a22f930f4684672f9367d2e2bfdd676e667afe1815796baa834d202` |
| `uplay_r2_proxy32.dll` | 1,381,376 | `863db85c3dad6e2b0c30d82d54197b73305f524caac4a43ea550354779935399` |
| `uplay_r2_proxy64.dll` | 1,218,560 | `07f4f31ce437767d601079e1b14b5fc38160b956425504b4ee0bc49216bab815` |

**MSVC R1 proxies:** toolset 14.44.35207.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `uplay_r1_proxy32.dll` | 318,976 | `f481b838586cc35fb25fe0dac7f465250083c2e6ca416d020203c9658de0dfc6` |
| `uplay_r1_proxy64.dll` | 396,800 | `3593f6313bf3671862c11b87679c70a3f22ff496f75e7d43b62774afeee7b78c` |

**ach_core:** toolset 14.44.35207.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `ach_core32.dll` | 396,288 | `7f2037c2082d15d3bf05cf9b2001c91e6ea6b213acc29fa6e959e394fc8a25df` |
| `ach_core64.dll` | 483,328 | `9f0e4cc15d889fa8e317a0585dd4c8f36872dc07f1b5805869651b892043a41a` |

Update these tables whenever native source, `.def` files, flags, or the version resource change.

## 4. Testing a build

```powershell
python -m pytest -q
.\ach_core\tests\build_and_run_harness.ps1
```

Native proxy tests are skipped when their DLL or compiler is missing. To make them fail instead, as CI does,
set `$env:REQUIRE_NATIVE_TESTS = "1"` and put `mingw32\bin` and `ucrt64\bin` on `PATH`.

## 5. How a proxy is installed

The proxy takes the name of the game's Ubisoft loader. The original stays beside it under the name the
`.def` forwarders expect:

| Loader | Original is renamed to |
|---|---|
| `uplay_r1_loader.dll`, `upc_r1_loader.dll` | `uplay_r1_orig32.dll` |
| `uplay_r1_loader64.dll`, `upc_r1_loader64.dll` | `uplay_r1_orig64.dll` |
| `uplay_r2_loader.dll`, `upc_r2_loader.dll` | `uplay_r2_orig32.dll` |
| `uplay_r2_loader64.dll`, `upc_r2_loader64.dll` | `uplay_r2_orig64.dll` |

`uplay_ach_map.ini` beside the DLL holds the Steam AppID and the achievement names. The Hub creates all of
this and can roll it back.
