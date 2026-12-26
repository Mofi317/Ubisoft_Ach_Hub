# Universal Ubisoft Achievements Hub (v1.3.3)

> Modern dark-mode Windows utility for **Offline / Legacy Uplay R1 & R2 Achievement Tracking**, static PE diagnostics, and non-destructive **Local JSON mirroring to Achievement Watcher** across **Orbit**, **Uplay R1**, **Ubisoft Connect R1**, and **Uplay / Ubisoft Connect R2** titles (`x86` & `x64`).

Unlocked achievements are written atomically to **`%APPDATA%\GSE Saves\<SteamAppId>\achievements.json`** (with optional **Local JSON mirroring to Achievement Watcher** via `Goldberg SteamEmu Saves`) for instant live toast notifications in **Achievement Watcher** and **Achievement Watcher Next**.

---

## Overview

Ubisoft PC releases span more than a decade of distinct client and loader ABIs — from legacy 2011 Orbit bridges and 32-bit/64-bit Uplay R1 loaders to modern Ubisoft Connect R1 (`upc_r1`) and R2 (`uplay_r2` / `upc_r2`) interfaces.

**Universal Ubisoft Achievements Hub** performs static PE32 / PE32+ analysis on each game folder to determine architecture, loader ABI generation, and module integrity, deploys the appropriate non-destructive bridge with automatic SHA-256 backups, and mirrors unlocked achievements cleanly into standard local JSON files for Achievement Watcher.

---

## Key Features

- **1-Click `Quick Play` Workflow:** Pick any game folder (root, `bin\`, `bin_plus\`, or `src\SYSTEM\`), click **Auto-Detect**, and click **Setup & Play Now (Auto)**.
- **`ach_core` Universal Capture Engine (`ach_core/`, new in 1.3.0):**
  - One DLL for Uplay R1 and R2 (`x86` & `x64`) that sits beside the game as `version.dll`, `dinput8.dll`, or `ach_core.asi`. The game's Ubisoft loader is not renamed or replaced.
  - Saves each unlock to `GSE Saves` itself, so achievements and notifications do not need the Hub to be running. The Hub reads the same unlocks from an event journal as a backup.
  - Quick Play uses it by default. Light Proxy, Side-load, and LumaPlay are still available, and **Capture Engine** in the settings changes the default.
- **Pure-Python PE32 / PE32+ Diagnostics (`core/pe_detector.py`):**
  - Detects architecture (`x86` / `x64`), static & delay imports, companion engine DLLs (`FC64.dll`, `FC3_d3d11.dll`, etc.), and protected/packed modules.
  - Performs **Non-standard / Modified PE section inspection**, Ubisoft Authenticode signature verification, and forwarded-proxy detection on existing loader DLLs.
  - Automatically skips non-game helper executables (`IGE_WPF64.exe`, `QuickSFV.EXE`, updaters, installers, editors) and warns when an unpacked binary has no achievement API imports compiled in.
- **Offline / Legacy Uplay R1 & R2 Achievement Tracking (`native_proxy/`):**
  - **Uplay R1 / `upc_r1` Bridge Proxy (`x86` & `x64`):** Intercepts `UPLAY_Init`, `UPLAY_Quit`, `UPLAY_ACH_EarnAchievement`, `UPLAY_ACH_Write`, and `UPLAY_WIN_SetActionsCompleted` while forwarding the other 139 exports straight to the preserved original loader (`uplay_r1_orig32/64.dll`).
  - **Uplay R2 / `upc_r2` Bridge Proxy (`x86` & `x64`):** Intercepts `UPC_Init`, `UPC_Uninit`, and `UPC_AchievementUnlock` while forwarding the other 109 exports straight to `uplay_r2_orig32/64.dll` — enabling local achievement tracking without altering existing game saves.
- **LumaPlay Registry Bridge Integration (`adapters/lumaplay.py`):**
  - Clean loader selection (`2011` / `2013` / `2018` / `x64` + 100% export coverage verification), `UbiAPI.dll` Authenticode checks, automatic `LumaPlay.ini` generation, event-driven Win32 Registry live watching, and `LumaPlay.log` `UplayGameID` mismatch detection.
- **Safe Deployment & 1-Click Rollback (`core/file_deployer.py`):**
  - Every file write uses atomic replacement, SHA-256 hash verification, persistent manifests, antivirus quarantine detection (`WinError 225` / `Errno 22`), and 1-click full rollback. Several setups in one game are undone one at a time, newest first.
  - Games with Easy Anti-Cheat or BattlEye are refused.
  - Built-in UAC elevation fallback (`ShellExecuteW("runas")`) for titles requiring Administrator privileges (`WinError 740`).
- **Built-in Catalog & Keyless Steam Schema Fetcher:**
  - Ships with **35 pre-configured Ubisoft titles** (1,700+ Steam achievement schemas) plus 1-click **+ Fetch Game from Steam** (no Steam API key required).
- **Local JSON Mirroring & Persistent Diagnostics (`core/app_logger.py`):**
  - Atomic writes to `GSE Saves` with optional **Local JSON mirroring to Achievement Watcher** (`Goldberg SteamEmu Saves`) for full compatibility with both Achievement Watcher Next and 1.6.8.
  - **Check Game Log** inside `Quick Play` parses both `uplay_ach_debug.log` (`ach_core` and Light Proxy) and `LumaPlay.log` in one click.
  - Persistent rotating app log at **`logs/ubisoft_ach_hub.log`** with main-thread, worker-thread, and Tkinter crash hooks.

---

## Supported Systems & Live-Verified Matrix

| System / Generation | Architecture | Bridge Mode | Verified Live Title |
|---|---|---|---|
| **Uplay R1 (2013)** (`UPLAY_Startup`) | `x86` (32-bit) | LumaPlay + Registry Watcher | Assassin's Creed IV: Black Flag |
| **Orbit + R1 (2011)** (`UPLAY_ACH_Write`) | `x86` (32-bit) | Light R1 Proxy | Assassin's Creed Revelations |
| **Orbit + R1 (2012 Legacy Bridge ABI)** | `x86` (32-bit) | Light R1 Proxy | Far Cry 3 (v1.05) |
| **Ubisoft Connect R1 (`upc_r1_loader.dll`)** | `x86` (32-bit) | Light R1 Proxy | Far Cry 3 (2024 build) |
| **Uplay R1 (2013 Multi-Hop Loader)** | `x86` (32-bit) | Light R1 Proxy (`Quick Play`) | Rayman Legends (2021 build) |
| **Uplay R1 (Protected Engine DLL)** | `x64` (64-bit) | Light R1 Proxy (`Quick Play`) | Far Cry 4 |
| **Uplay / Ubisoft Connect R2 (`upc_r2`)** | `x64` (64-bit) | Light R2 Proxy (`Quick Play`) | Scott Pilgrim vs. The World CE |
| **Uplay R1, Orbit era** | `x86` (32-bit) | `ach_core` | Far Cry 3 |
| **Uplay R1** | `x64` (64-bit) | `ach_core` | Far Cry Primal, Assassin's Creed Rogue |
| **Uplay R2** | `x64` (64-bit) | `ach_core` | Scott Pilgrim vs. The World CE |

See [`TESTED_GAMES.md`](TESTED_GAMES.md) for every test, including the partial ones.

**OS Requirements:** Windows 10 / Windows 11 (64-bit). Compatible with **Achievement Watcher Next** (native `GSE Saves` monitoring) and **Achievement Watcher 1.6.8** (enable *Also Mirror Goldberg Saves*).

---

## Using with Achievement Watcher Next

[Achievement Watcher Next](https://github.com/Shirowwww/Achievement-Watcher-Next) reads `%APPDATA%\GSE Saves\<SteamAppId>\achievements.json` out of the box, so unlocks recorded by the Hub show up there with no extra setup. Keep *Also Mirror Goldberg Saves* **off** with AW Next; it is only needed for Achievement Watcher 1.6.8.

AW Next also offers its own fixes for Ubisoft games, including an achievement proxy built from this project's `native_proxy/` source. **Use one tool per game:**

- If AW Next's Uplay fix or achievement proxy is already in the game folder, the Hub detects it and asks before changing anything.
- To switch to the Hub, turn the fix off in AW Next first so it can restore the original loader.

If an R2 game launches but never records anything, use **Export Bug Report** and look at `AUTO_FLAGS` in `summary.txt`:

| Flag | Meaning |
|---|---|
| `R2_TICKET_EMPTY` | The R2 loader has an empty `Ticket`, so some games act as signed out. The Hub reports this but never fills it in. |
| `R2_INI_SHADOWED` | Both `upc_r2.ini` and `uplay_r2.ini` exist; the first one is read first. |
| `R2_ACHSAVEPATH_UNSUPPORTED` | The loader looks too old for `AchSavePath`, so unlocks may stay in its own save folder. |
| `AW_NEXT_FIX_ACTIVE` / `AW_NEXT_PROXY_ACTIVE` | AW Next already handles this game. |

---

## Quick Start

### Option A — Standalone Portable Release ZIP (Recommended)
1. Download the release `.zip` archive (`Ubisoft_Ach_Hub_v1.3.3_Public.zip` from GitHub Releases) and **extract the entire folder** anywhere writable (for example `C:\Tools\Ubisoft_Ach_Hub`).
2. Double-click **`Ubisoft_Ach_Hub.exe`** (no Python installation required; launches immediately with no temporary extraction). `games_db.json`, `runtime\`, and `logs\ubisoft_ach_hub.log` all reside directly beside `Ubisoft_Ach_Hub.exe`.
3. In the **Quick Play** tab:
   - Click **Browse Folder** (select the game root or `bin\` folder) and click **Auto-Detect**.
   - Click **Setup & Play Now (Auto)** to back up existing files, deploy the optimal bridge, and launch the game.
   - After playing, click **Check Game Log** to confirm live unlocks or **Rollback Last Setup** to restore original files cleanly.

> **Verify archive integrity:** Compare the downloaded `.zip` against `SHA256SUMS.txt` using PowerShell:
> ```powershell
> Get-FileHash .\Ubisoft_Ach_Hub_v1.3.3_*.zip -Algorithm SHA256
> ```

### Option B — Run from Source
```powershell
pip install -r requirements.txt
python main.py
```
*(Or double-click `Run_Hub.bat`.)*

The source contains no DLLs, so a setup fails until they are there. Build them (see below), or copy the folder `runtime\proxy` from the release ZIP into the project.

### Building the Native DLLs
See [`native_proxy/BUILDING.md`](native_proxy/BUILDING.md) for the toolchains, exact commands, and reference SHA-256 hashes.

### Building Portable `--onedir` `.zip` Packages (PyInstaller)
```powershell
pip install pyinstaller

# Full local build (bundles local runtime/ assets beside the EXE) -> dist\Ubisoft_Ach_Hub_v1.3.3_Full_AIO.zip
.\build_exe.ps1

# Clean open-source Public Release ZIP (for GitHub Releases; excludes third-party/Ubisoft DLLs) -> dist\Ubisoft_Ach_Hub_v1.3.3_Public.zip
.\build_exe.ps1 -Mode public

# Build both ZIP packages + regenerate dist\SHA256SUMS.txt
.\build_exe.ps1 -Mode both
```
Each `--onedir` build places `Ubisoft_Ach_Hub.exe`, `games_db.json`, `HOW_TO_USE.txt`, and `runtime\` directly in the root folder (with Python/GUI internals neatly inside `_internal\`), so optional user-supplied loaders can be placed directly into `runtime\` at any time.

---

## Troubleshooting (`logs/ubisoft_ach_hub.log`)

Every session records full environment info, deployment actions, and any unhandled tracebacks to a rotating UTF-8 log at **`logs/ubisoft_ach_hub.log`** (2 MB × 3 backups). Click **App Log** in the top-right header of the app to open it immediately.

| Symptom | Where to Check | Fix |
|---|---|---|
| **Setup fails with `WinError 225` / `Errno 22` / antivirus block** | `logs/ubisoft_ach_hub.log` | Windows Defender or AV quarantined a copied DLL (`uplay_r1_orig*.dll` or proxy). Add an exclusion for your game folder and click **Setup & Play Now (Auto)** again. |
| **Game won't unlock achievements after setup** | Click **Check Game Log** in `Quick Play` (`uplay_ach_debug.log` or `LumaPlay.log`) | Read **What to check** in that window: it names the most likely reason, from "the DLL was never loaded" to "the game sent no unlock". If `LumaPlay.log` shows a different `UplayGameID`, update the game's Uplay ID in the schema editor. |
| **Windows 11: "Smart App Control blocked …"** | Windows Security > Protection history | Smart App Control blocks every program and DLL that has no signature, and ours have none yet. Windows offers no exception for a single program, so the Hub cannot work while it is on. Turning it off lowers the protection of the whole PC: decide that for yourself. |
| **The log is healthy, but nothing is unlocked** | **Check Game Log** | Most games send an achievement only once and not again for a save that already has it. Try one that is still open, or start a new game. Some R2 games (Avatar: Frontiers of Pandora) send nothing while they think you are signed out; the window tells you if that applies. |
| **The game does not start with the Light Proxy, or says `Error 0 checking DLL signature!`** | Setup message | Some games refuse to run without Ubisoft's own signed loader (Watch_Dogs, Watch Dogs 2, Watch Dogs: Legion). Click **Rollback Last Setup** and use `ach_core`, which leaves the loader as it is. The Hub now refuses the Light Proxy in that case. |
| **Linux / Proton: no log file appears** (not tested by us) | `uplay_ach_debug.log` | Wine prefers its own `version.dll`. Set the launch option `WINEDLLOVERRIDES="version=n,b" %command%`, or `dinput8=n,b` if the Hub installed `dinput8.dll`. |
| **Achievement saved in JSON, but no desktop popup toast** | `Quick Play` progress bar + `GSE Saves\<AppId>\achievements.json` | Exclusive Fullscreen suppresses Windows toasts — switch the game to **Borderless Windowed** mode. If using Achievement Watcher 1.6.8, enable *Also Mirror Goldberg Saves*. |
| **The log says `Refusing to overwrite corrupt achievements file`** | `GSE Saves\<AppId>\achievements.json` | The file is damaged, for example after a power failure. Select the game and click **Repair File** in the Bridge & Diagnostics tab. It keeps what can still be read for certain, lists the rest, and keeps a copy of the damaged file. It also repairs the copy in `Goldberg SteamEmu Saves`. |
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
├── version_info.txt         # Windows PE FileVersion / ProductVersion metadata (1.3.3.0)
├── core/
│   ├── app_logger.py        # Rotating persistent logger & global crash hooks
│   ├── detector.py          # Game folder matcher & Game Doctor diagnostics
│   ├── pe_detector.py       # Pure-Python PE32/PE32+ import, export & modified-section inspector
│   ├── proxy_deployer.py    # ach_core, Light Proxy & Side-load deployer, rollback records, log parser
│   ├── file_deployer.py     # Atomic deploy, SHA-256 verify, backup & rollback
│   ├── gse_writer.py        # Atomic GSE Saves & Achievement Watcher JSON mirror writer
│   ├── schema_fetcher.py    # Keyless Steam SSR / Web API / Ubisoft cache fetcher
│   ├── runtime_paths.py     # Script & PyInstaller frozen path resolution
│   └── ...                  # ini_manager, dll_manager, save_vault, tray_service
├── adapters/                # Offline / Legacy R1 & R2 achievement telemetry adapters
├── ach_core/                # C++ source & native tests of the ach_core capture engine
├── native_proxy/            # C++ source & .def files for R1/R2 proxies & dynamic loader
├── runtime/                 # User-supplied / compiled DLLs (excluded from Git via .gitignore)
├── tests/                   # Unit & integration test suite (pytest)
├── Ubisoft_Ach_Hub.spec     # PyInstaller --onedir build specification (full / public)
└── build_exe.ps1            # One-command pytest + --onedir ZIP packager + SHA256SUMS generator
```

---

## For Maintainers

[`HANDOFF.md`](HANDOFF.md) explains the design rules, the open points, and how to test and release.

---

## Legal & Repository Hygiene

This Git repository contains **only** original Python/C++ source code, unit tests, icons, and public metadata. Copyrighted Ubisoft binaries, third-party emulators, local configs, save vaults, deployment backups, build artifacts, and logs are strictly excluded via `.gitignore` (see `runtime/README.md` for optional local asset placement).
