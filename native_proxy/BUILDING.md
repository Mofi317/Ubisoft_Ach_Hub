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
| `uplay_r1_proxy32.dll` | 1,399,296 | `47af8295e4d89122efc3356f828e4c7aa7831e59ccb3465f8bfe5b62d69e65b9` |
| `uplay_r1_proxy64.dll` | 1,233,920 | `2a5317a50a5788508fdd169a733e1c6aa497594de0208aafa135a63c4dab7ca2` |
| `uplay_r1_sideload32.dll` | 1,387,520 | `087b8bad177ec777e77c9da9230be8caac1f7c3ce0d32aa9d9d401a2bcae72be` |
| `uplay_r1_sideload64.dll` | 1,223,680 | `226e64e48e2941edb855ec350126a18b1c1c38e442a67119b55a94231e2c55e6` |
| `uplay_r2_proxy32.dll` | 1,387,008 | `b3dc29a8285cfa2ce365bbb207984cc6bcd8172c9f7ad1cb5f0129e7e049f841` |
| `uplay_r2_proxy64.dll` | 1,222,144 | `b559e4dc8afd6371dc837e39b8e01871f3f31aaa9bf25913faa697ffc830a018` |

**MSVC R1 proxies:** toolset 14.44.35207.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `uplay_r1_proxy32.dll` | 322,048 | `eb4cadef2118f699b88c01ca66fdc8d4926672c4fe4b1d8b1236e7b94347508a` |
| `uplay_r1_proxy64.dll` | 401,408 | `b2083f9579d60a1bd468f5e89a2158835e877621e8ec226125a43bad89fad557` |

**ach_core:** toolset 14.44.35207.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `ach_core32.dll` | 431,616 | `62e6a0f006cdd4a81122c3e2ff6a2bfc143f1deb776c1323b9a10e9600a09e16` |
| `ach_core64.dll` | 526,848 | `2415618cd5a9454e5c90aab066c7d456a296077c727703829d5d7246b03aa02e` |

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

### Optional `[Settings]` keys

Both are off by default, and the Hub does not write them. They are for tools that ship the proxy themselves.

| Key | Effect when set to `1` |
|---|---|
| `RecordOnlyAccepted` | Saves an unlock only if the original loader accepts the call: R1 returns a nonzero C `bool`, R2 returns `0` or higher. A missing original counts as a refusal. By default every unlock is saved, because some cracks report failure for valid unlocks. |
| `RawUnmappedIds` | Saves an id that is missing from `[Map]` as its bare number instead of `Achievement_<id>`. `KeyPrefix` still wins when it is set. The Hub treats this key as a sign that Achievement Watcher Next installed the proxy. |

`uplay_ach_debug.log` stops growing at 1 MiB and is started again the next time the game runs. Set
`DebugLog=0` to turn it off.
