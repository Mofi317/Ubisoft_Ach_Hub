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
| `uplay_r1_proxy32.dll` | 1,394,688 | `82e6a571ac21ed853cc35f2c83b7f51de8082f72e320ad7235568a5c3886023c` |
| `uplay_r1_proxy64.dll` | 1,235,968 | `8dd42ab665eb5be2df51cb68ecbbc6f56c489912500ddcc96d06bf9e867aaa6f` |
| `uplay_r1_sideload32.dll` | 1,384,960 | `702594606a17d80a9aa9e2d8b0a2266e6a55f1f2d339f8e0cc35554ddb87d252` |
| `uplay_r1_sideload64.dll` | 1,227,776 | `d069fd513bac30f309877623d9a3d6a653a924e7dd1e11a882ede8804773b760` |
| `uplay_r2_proxy32.dll` | 1,402,368 | `83c0d6f3d26b39668f077735864d0880b10dc9b07f8a518f6354af64ac2efcb0` |
| `uplay_r2_proxy64.dll` | 1,235,456 | `503cd1dcf27c95fb6cac7b8e35a55afb8c2027f38582f74a8833d5525008c761` |

**MSVC R1 proxies:** toolset 14.44.35207.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `uplay_r1_proxy32.dll` | 351,232 | `ad9357d9cc7f590ffc78a18026736be36e68f1827884692476ca081b705b17af` |
| `uplay_r1_proxy64.dll` | 432,640 | `e384240fb1340d2a3a1de5ffd4b18933f74a9b5880f1202aeab270020d9401e6` |

**ach_core:** toolset 14.44.35207.

| DLL | Bytes | SHA-256 |
|---|---:|---|
| `ach_core32.dll` | 444,416 | `088761e769ef041a85af9337f335c74d15b8be3de8b7ebd769206740b9863ac6` |
| `ach_core64.dll` | 540,160 | `0c8b58bfc11c56d868299d2f87f5e82b20e304f5ef99b56198b438c6920da38c` |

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
| `RecordOnlyAccepted` | Saves an unlock only if the original loader accepts the call: R1 returns a nonzero C `bool` (`UPLAY_ACH_Write` returns `0`), R2 returns `0` or higher. A missing original counts as a refusal. By default every unlock is saved, because some cracks report failure for valid unlocks. |
| `RawUnmappedIds` | Saves an id that is missing from `[Map]` as its bare number instead of `Achievement_<id>`. `KeyPrefix` still wins when it is set. The Hub treats this key as a sign that Achievement Watcher Next installed the proxy. |

`uplay_ach_debug.log` stops growing at 1 MiB and is started again the next time the game runs. Set
`DebugLog=0` to turn it off.
