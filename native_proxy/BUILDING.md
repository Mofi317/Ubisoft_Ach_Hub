# Building the native DLLs from source

Every native DLL the Hub uses can be built from this repository. The build scripts produce
**byte-identical output** for the same source and the same toolchain version, from any folder, so you
can compare your SHA-256 with the reference tables below.

| Script | Toolchain | Output |
|---|---|---|
| `native_proxy\build_proxies.ps1` | MinGW-w64 (MSYS2) | 6 DLLs: R1 and R2 proxies and the `version.dll` side-load, x86 + x64. **These ship in the Public release.** |
| `native_proxy\build_proxies_msvc.ps1` | MSVC 2022 | R1 proxies only, x86 + x64 (alternative build with version info) |
| `ach_core\build_ach_core.ps1` | MSVC 2022 | `ach_core32.dll`, `ach_core64.dll` |

The proxies include `ach_core\ach_core_json.h` through `native_proxy\proxy_save.h`, so keep both folders side by side.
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
| `uplay_r1_proxy32.dll` | 1,377,280 | `e7f044cc91f37a22416173169dac46f5c542d0c74ea3cfd39c763d51ac0a3fa3` |
| `uplay_r1_proxy64.dll` | 1,233,408 | `58883396f054a9541d0cf69da7e21831e939414fa3630802a4ec03f935f16012` |
| `uplay_r1_sideload32.dll` | 1,368,064 | `c334488eda34b42954606aee186ce3c4d28e2c78d28146c59b9d2556f9c94f73` |
| `uplay_r1_sideload64.dll` | 1,222,144 | `c5ab1f9d8ac1b703141bcb752e8a57d9c2f9769a804d39fdc35a1cbf334b54e0` |
| `uplay_r2_proxy32.dll` | 1,392,640 | `5cc296d7d3be8f607dbaf35e8aa0b7004288a2277713085a9390e12525166677` |
| `uplay_r2_proxy64.dll` | 1,231,872 | `252287a3889b8e11591d9586d318e7c4700ea3383e7795332fcf79df618e9b57` |

**MSVC R1 proxies:** toolset 14.44.35207.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `uplay_r1_proxy32.dll` | 355,328 | `dfd86a12218649e41ace0441e8632a4bf049f79247ec72913093360a95f25208` |
| `uplay_r1_proxy64.dll` | 438,272 | `3d290cbf983ec1c88bcb0be126b7d1cc9774b52123a7a9e511de6dfbcde00aa4` |

**ach_core:** toolset 14.44.35207.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `ach_core32.dll` | 455,680 | `a012f476f88e8b70900db932d7ba9f71edd442be5879edf6e5057b39c3ea486a` |
| `ach_core64.dll` | 552,960 | `781f6e7d4d008f320ceba88daa1761a567e10965e8f26edf07f9a2559277a06d` |

Update these tables whenever native source, `.def` files, flags, or the version resource change, and only after the new DLLs were
tested in a real game: `tools/check_package.py` lets a package into a release only if its DLLs match them.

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
| `RecordOnlyAccepted` | Saves an unlock only if the original loader accepts the call: R1 returns a nonzero C `bool` (`UPLAY_ACH_Write` returns `0`), R2 returns `0` or higher. A missing original counts as a refusal. By default every unlock is saved, because some cracks report failure for valid unlocks. |
| `RawUnmappedIds` | Saves an id that is missing from `[Map]` as its bare number instead of `Achievement_<id>`. `KeyPrefix` still wins when it is set. The Hub treats this key as a sign that Achievement Watcher Next installed the proxy. |

`uplay_ach_debug.log` stops growing at 1 MiB and is started again the next time the game runs. Set
`DebugLog=0` to turn it off.
