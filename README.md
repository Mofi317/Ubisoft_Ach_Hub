# Universal Ubisoft Achievements Hub (v1.0.0)

> Modern dark-mode Windows achievement bridge, PE diagnostics inspector, and safe 1-click deployment manager for **Ubisoft PC games** across **every PC generation** — **Orbit**, **Uplay R1**, **Ubisoft Connect R1**, and **Uplay / Ubisoft Connect R2** (`x86` & `x64`).

Achievements are written atomically to **`%APPDATA%\GSE Saves\<SteamAppId>\achievements.json`** (with optional mirroring to `Goldberg SteamEmu Saves`) for instant live toast notifications in **Achievement Watcher** and **Achievement Watcher Next**.

---

## Overview

Ubisoft PC releases span more than a decade of incompatible loader ABIs — from legacy 2011 Orbit bridges and 32-bit/64-bit Uplay R1 loaders to modern Ubisoft Connect R1 (`upc_r1`) and R2 (`uplay_r2` / `upc_r2`) releases.

**Universal Ubisoft Achievements Hub** inspects each game binary statically (PE32 / PE32+), identifies its exact architecture, loader generation, and crack/packer layout, deploys the right non-destructive bridge with automatic SHA-256 backups, and streams unlocked achievements straight into standard GSE Saves JSON files.

---

## Key Features

- **1-Click `Quick Play` Workflow:** Pick any game folder (root, `bin\`, `bin_plus\`, or `src\SYSTEM\`), click **Auto-Detect**, and click **Setup & Play Now (Auto)**.
- **Pure-Python PE32 / PE32+ Inspector (`core/pe_detector.py`):**
  - Detects architecture (`x86` / `x64`), static & delay imports, companion engine DLLs (`FC64.dll`, `FC3_d3d11.dll`, etc.), and VMProtect-packed modules.
  - Audits existing loader DLLs for Ubisoft Authenticode signatures, forwarded proxies, and scene crack sections (`.3dm`, `.rld`, `.vmp`, `.upx`, `.themida`, `.enigma`, `.aspack`).
  - Automatically ignores helper/redist EXEs (`IGE_WPF64.exe`, `QuickSFV.EXE`, updaters, installers, editors) and warns when an unpacked binary has no achievement API imports compiled in.
- **Universal Lightweight Proxies (`native_proxy/`):**
  - **Uplay R1 / `upc_r1` Proxy (`x86` & `x64`):** Intercepts `UPLAY_Init`, `UPLAY_Quit`, `UPLAY_ACH_EarnAchievement`, `UPLAY_ACH_Write`, and `UPLAY_WIN_SetActionsCompleted` while forwarding all remaining 134 exports straight to the preserved original loader (`uplay_r1_orig32/64.dll`).
  - **Uplay R2 / `upc_r2` Proxy (`x86` & `x64`):** Intercepts `UPC_Init`, `UPC_Uninit`, and `UPC_AchievementUnlock` while forwarding all remaining 99 exports straight to `uplay_r2_orig32/64.dll` — enabling achievement tracking without modifying saves or existing loaders.
- **Full LumaPlay Integration (`adapters/lumaplay.py`):**
  - Clean loader selection (`2011` / `2013` / `2018` / `x64` + 100% export coverage verification), `UbiAPI.dll` Authenticode check, automatic `LumaPlay.ini` generation, event-driven Win32 Registry live watcher, and `LumaPlay.log` `UplayGameID` mismatch detection.
- **Safe Deployment & 1-Click Rollback (`core/file_deployer.py`):**
  - Every file write uses atomic replacement, SHA-256 hash verification, persistent manifests, antivirus quarantine detection (`WinError 225` / `Errno 22`), and 1-click full rollback.
  - Built-in UAC elevation fallback (`ShellExecuteW("runas")`) for titles requiring Administrator privileges (`WinError 740`).
- **Built-in Catalog & Keyless Steam Schema Fetcher:**
  - Ships with **27 pre-configured Ubisoft titles** (1,500+ real Steam achievements) plus 1-click **+ Fetch Game from Steam** (no Steam API key required).
- **Unified Diagnostics & Persistent Crash Logging (`core/app_logger.py`):**
  - **Check Game Log** inside `Quick Play` parses both `uplay_ach_debug.log` (Light Proxy) and `LumaPlay.log` in one click.
  - Persistent rotating app log at **`logs/ubisoft_ach_hub.log`** with main-thread, worker-thread, and Tkinter crash hooks.

---

## Supported Systems & Live-Verified Matrix

| System / Generation | Architecture | Bridge Mode | Verified Live Title |
|---|---|---|---|
| **Uplay R1 (2013)** (`UPLAY_Startup`) | `x86` (32-bit) | LumaPlay + Registry Watcher | Assassin's Creed IV: Black Flag |
| **Orbit + R1 (2011)** (`UPLAY_ACH_Write`) | `x86` (32-bit) | Light R1 Proxy | Assassin's Creed Revelations |
| **Orbit + R1 (2012 RELOADED Bridge)** | `x86` (32-bit) | Light R1 Proxy | Far Cry 3 (v1.05) |
| **Ubisoft Connect R1 (`upc_r1_loader.dll`)** | `x86` (32-bit) | Light R1 Proxy | Far Cry 3 (2024 build) |
| **Uplay R1 (2-hop RELOADED)** | `x86` (32-bit) | Light R1 Proxy (`Quick Play`) | Rayman Legends (2021 build) |
| **Uplay R1 (VMProtect + 3DM)** | `x64` (64-bit) | Light R1 Proxy (`Quick Play`) | Far Cry 4 |
| **Uplay / Ubisoft Connect R2 (`upc_r2`)** | `x64` (64-bit) | Light R2 Proxy (`Quick Play`) | Scott Pilgrim vs. The World CE |

**OS Requirements:** Windows 10 / Windows 11 (64-bit). Works alongside **Achievement Watcher Next** (native `GSE Saves` support) and **Achievement Watcher 1.6.8** (enable *Mirror Goldberg Saves*).

---

## Quick Start

### Option A — Standalone Portable Release ZIP (Recommended)
1. Download the release `.zip` archive (`Ubisoft_Ach_Hub_v1.0.0_Public.zip` from GitHub Releases, or the All-in-One package) and **extract the entire folder** anywhere writable (for example `C:\Tools\Ubisoft_Ach_Hub`).
2. Double-click **`Ubisoft_Ach_Hub.exe`** (no Python installation required; launches instantly with no temp extraction). `games_db.json`, `runtime\`, and `logs\ubisoft_ach_hub.log` all live directly beside `Ubisoft_Ach_Hub.exe`.
3. In the **Quick Play** tab:
   - Click **Browse Folder** (select the game root or `bin\` folder) and click **Auto-Detect**.
   - Click **Setup & Play Now (Auto)** to back up existing files, deploy the optimal bridge, and launch the game.
   - After playing, click **Check Game Log** to confirm live unlocks or **Rollback Last Setup** to restore original files cleanly.

> **Verify archive integrity:** Compare the downloaded `.zip` against `SHA256SUMS.txt` using PowerShell:
> ```powershell
> Get-FileHash .\Ubisoft_Ach_Hub_v1.0.0_*.zip -Algorithm SHA256
> ```

### Option B — Run from Source
```powershell
pip install -r requirements.txt
python main.py
```
*(Or double-click `Run_Hub.bat`.)*

### Building Portable `--onedir` `.zip` Packages (PyInstaller)
```powershell
pip install pyinstaller

# Full All-in-One ZIP (bundles local runtime/ assets beside the EXE) -> dist\Ubisoft_Ach_Hub_v1.0.0_Full_AIO.zip
.\build_exe.ps1

# Clean open-source Public Release ZIP (for GitHub Releases; excludes third-party/Ubisoft DLLs) -> dist\Ubisoft_Ach_Hub_v1.0.0_Public.zip
.\build_exe.ps1 -Mode public

# Build both ZIP packages + regenerate dist\SHA256SUMS.txt
.\build_exe.ps1 -Mode both
```
Each `--onedir` build places `Ubisoft_Ach_Hub.exe`, `games_db.json`, `HOW_TO_USE.txt`, and `runtime\` directly in the root folder (with Python/GUI internals neatly inside `_internal\`), so you can inspect or drop optional loaders directly into `runtime\` at any time.

---

## Troubleshooting (`logs/ubisoft_ach_hub.log`)

Every session records full environment info, deployment actions, and any unhandled tracebacks to a rotating UTF-8 log at **`logs/ubisoft_ach_hub.log`** (2 MB × 3 backups). Click **App Log** in the top-right header of the app to open it immediately.

| Symptom | Where to Check | Fix |
|---|---|---|
| **Setup fails with `WinError 225` / `Errno 22` / antivirus block** | `logs/ubisoft_ach_hub.log` | Windows Defender or AV quarantined a copied DLL (`uplay_r1_orig*.dll` or proxy). Add an exclusion for your game folder and click **Setup & Play Now (Auto)** again. |
| **Game won't unlock achievements after setup** | Click **Check Game Log** in `Quick Play` (`uplay_ach_debug.log` or `LumaPlay.log`) | Confirm the proxy initialized (`INIT`) and received unlock calls (`UNLOCK`). If `LumaPlay.log` shows a different `UplayGameID`, update the game's Uplay ID in the schema editor. |
| **Achievement saved in JSON, but no desktop popup toast** | `Quick Play` progress bar + `GSE Saves\<AppId>\achievements.json` | Exclusive Fullscreen suppresses Windows toasts — switch the game to **Borderless Windowed** mode. If using Achievement Watcher 1.6.8, enable *Also Mirror Goldberg Saves*. |
| **Game requires Administrator rights (`WinError 740`)** | `logs/ubisoft_ach_hub.log` | Handled automatically via UAC prompt (`runas`); accept the elevation dialog when launching. |
| **Want to revert a game folder to its original state** | **Rollback Last Setup** button (`Quick Play` / `Bridge & Diagnostics`) | Restores exact SHA-256 verified backups recorded in `deploy_backups/`. |

---

## Running Tests

```powershell
python -m pytest -v
```

---

## Project Structure

```text
Ubisoft_Ach_Hub/
├── main.py                  # Modern CustomTkinter Dark-Mode GUI (5 tabs)
├── games_db.json            # Built-in Ubisoft catalog & Steam achievement schemas
├── assets/app_icon.ico      # Multi-resolution application icon (16–256 px)
├── version_info.txt         # Windows PE FileVersion / ProductVersion metadata (1.0.0.0)
├── core/
│   ├── app_logger.py        # Rotating persistent logger & global crash hooks
│   ├── detector.py          # Game folder matcher & Game Doctor diagnostics
│   ├── pe_detector.py       # Pure-Python PE32/PE32+ import/export/crack inspector
│   ├── proxy_deployer.py    # Universal R1 & R2 Light Proxy deployer + log parser
│   ├── file_deployer.py     # Atomic deploy, SHA-256 verify, backup & rollback
│   ├── gse_writer.py        # Atomic GSE Saves & Goldberg JSON writer
│   ├── schema_fetcher.py    # Keyless Steam SSR / Web API / Ubisoft cache fetcher
│   ├── runtime_paths.py     # Script & PyInstaller frozen path resolution
│   └── ...                  # ini_manager, dll_manager, save_vault, tray_service
├── adapters/                # LumaPlay, Goldberg R2, Mini_Uplay R1, Spool, RUNE
├── native_proxy/            # C++ source & .def files for R1/R2 proxies & dynamic loader
├── runtime/                 # BYOB / compiled DLLs (excluded from Git via .gitignore)
├── tests/                   # Unit & integration test suite (pytest)
├── Ubisoft_Ach_Hub.spec     # PyInstaller --onedir build specification (full / public)
└── build_exe.ps1            # One-command pytest + --onedir ZIP packager + SHA256SUMS generator
```

---

## Legal & Repository Hygiene

This Git repository contains **only** original Python/C++ source code, unit tests, icons, and public metadata. Copyrighted Ubisoft binaries, third-party emulators, local configs, save vaults, deployment backups, build artifacts, and logs are strictly excluded via `.gitignore` (see `runtime/README.md` for optional local asset placement).
