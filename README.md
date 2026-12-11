# Universal Ubisoft Achievements Hub (v2.0)

A modern, dark-mode Windows achievement bridge, PE diagnostics inspector, and safe 1-click deployment manager for **Ubisoft PC games** across **all generations** (**Orbit**, **Uplay R1**, **Ubisoft Connect R1**, and **Uplay / Ubisoft Connect R2**, both **32-bit `x86`** and **64-bit `x64`**).

Writes achievements atomically to **`%APPDATA%\GSE Saves\<SteamAppId>\achievements.json`** (with optional mirroring to `Goldberg SteamEmu Saves`) for instant live notifications in **Achievement Watcher** and **Achievement Watcher Next**.

---

## Highlights & Verified Support

- **1-Click `Quick Play` Workflow:** Pick any game folder (root or `bin\` / `src\SYSTEM\`), click **Auto-Detect**, and click **Setup & Play Now (Auto)**.
- **Pure-Python PE32 / PE32+ Inspector (`core/pe_detector.py`):**
  - Detects architecture (`x86` / `x64`), static & delay imports, companion engine DLLs (e.g. `FC64.dll`, `FC3_d3d11.dll`), and VMProtect-packed binaries.
  - Audits loader DLLs for Authenticode Ubisoft signatures, forwarded proxies, and scene crack sections (`.3dm`, `.rld`, `.vmp`, `.upx`, `.themida`, `.enigma`, `.aspack`).
  - Automatically skips non-game helper EXEs (`IGE_WPF64.exe`, `QuickSFV.EXE`, updaters, editors, redistributables) and flags older EXE builds that do not import achievement APIs.
- **Universal Lightweight Proxies (`native_proxy/`):**
  - **Uplay R1 / `upc_r1` Proxy (`x86` & `x64`):** Intercepts `UPLAY_Init`, `UPLAY_Quit`, `UPLAY_ACH_EarnAchievement`, `UPLAY_ACH_Write`, and `UPLAY_WIN_SetActionsCompleted` while forwarding all other 134 exports straight to the preserved original loader (`uplay_r1_orig32/64.dll`).
  - **Uplay R2 / `upc_r2` Proxy (`x86` & `x64`):** Intercepts `UPC_Init`, `UPC_Uninit`, and `UPC_AchievementUnlock` while forwarding all other 99 exports straight to `uplay_r2_orig32/64.dll` — unlocking live achievement tracking even on older Goldberg R2 / Denuvo bypass releases without touching game saves or cracks.
- **LumaPlay Integration (`adapters/lumaplay.py`):**
  - Automatic clean loader selection (`2011` / `2013` / `2018` / `x64` + 100% export verification), `UbiAPI.dll` Authenticode validation, `LumaPlay.ini` generation, Win32 event-driven Registry live watcher, and `LumaPlay.log` `UplayGameID` mismatch auto-fix.
- **Safe Deployment & Full Rollback (`core/file_deployer.py`):**
  - Every file modification uses atomic writes, SHA-256 hash verification, persistent manifests, antivirus/Defender block detection (`WinError 225` / `Errno 22`), and 1-click rollback.
  - Automatic elevation fallback (`ShellExecuteW("runas")`) for games that require Administrator privileges (`WinError 740`).
- **Unified Game Log & Persistent App Diagnostics (`core/app_logger.py`):**
  - **Check Game Log** in `Quick Play` inspects both `uplay_ach_debug.log` (R1/R2 Proxy) and `LumaPlay.log` in one click.
  - Rotating persistent application log at **`logs/ubisoft_ach_hub.log`** with global main-thread, worker-thread, and Tkinter crash hooks.
- **Keyless Steam Schema Fetcher & Built-in Catalog:**
  - Pre-loaded with **27 Ubisoft titles** (over 1,500 real Steam achievements) plus 1-click **+ Fetch Game from Steam** (no API key required).

### Live-Verified Generation Matrix

| Generation / Profile | Arch | Bridge Mode | Verified Live Title |
|---|---|---|---|
| `r1_2013` (`UPLAY_Startup`) | `x86` | LumaPlay + Registry Watcher | Assassin's Creed IV: Black Flag |
| `r1_2011_orbit` (`UPLAY_ACH_Write`) | `x86` | Light R1 Proxy | Assassin's Creed Revelations |
| `r1_2011_orbit` (2012 RELOADED Bridge) | `x86` | Light R1 Proxy | Far Cry 3 (v1.05) |
| `upc_r1` (`upc_r1_loader.dll`) | `x86` | Light R1 Proxy | Far Cry 3 (2024 build) |
| `r1_2013` (2-hop RELOADED) | `x86` | Light R1 Proxy (`Quick Play`) | Rayman Legends (2021 build) |
| `r1_unknown` (VMProtect `FC64.dll` + 3DM) | `x64` | Light R1 Proxy (`Quick Play`) | Far Cry 4 |
| `upc_r2` (`uplay_r2_loader64.dll` + Denuvo) | `x64` | Light R2 Proxy (`Quick Play`) | Scott Pilgrim vs. The World CE |

---

## Quick Start

### Option A — Standalone Executable
Double-click `dist\Ubisoft_Ach_Hub.exe` (or `Run_Hub.bat`). No console window, no Python required once built.

### Option B — Run from Source
```powershell
pip install -r requirements.txt
python main.py
```

### Build Standalone `.exe` (PyInstaller)
```powershell
pip install pyinstaller
.\build_exe.ps1
```
Produces a self-contained windowed executable at `dist\Ubisoft_Ach_Hub.exe`. Runtime assets placed in an external `runtime/` folder next to the `.exe` automatically override bundled assets.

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
├── games_db.json            # Built-in Ubisoft games & Steam achievement schemas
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
├── tests/                   # Comprehensive unit & integration test suite (pytest)
├── Ubisoft_Ach_Hub.spec     # PyInstaller build specification
└── build_exe.ps1            # One-command test + EXE build script
```

---

## Legal & Repository Hygiene

This repository contains **only** original Python/C++ source code, unit tests, and public metadata. Copyrighted Ubisoft binaries, third-party emulators, local configs, save vaults, deployment backups, and logs are excluded via `.gitignore` (see `runtime/README.md` for asset placement).
