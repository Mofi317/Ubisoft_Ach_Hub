# Changelog

All notable changes to **Universal Ubisoft Achievements Hub** are documented in this file.

## [Unreleased]

### Added
- **AW Next achievement-proxy detection:** the Hub recognises a proxy installed by Achievement Watcher Next and asks before setting up the same game, instead of only recognising AW Next's older Uplay fix.
- **R2 diagnostics in the bug report:** `R2_TICKET_EMPTY`, `R2_INI_SHADOWED`, and `R2_ACHSAVEPATH_UNSUPPORTED` explain common reasons an R2 game records nothing. Read-only; `Ticket` values are never exported or written.
- **Proxy options for other tools:** `RecordOnlyAccepted` and `RawUnmappedIds` in `uplay_ach_map.ini`, both off by default. Based on shirow's changes in Achievement Watcher Next.
- **8 more games:** Far Cry 3: Blood Dragon, Assassin's Creed III Remastered, Liberation HD, Chronicles (China, India, Russia), Shadows, and Valiant Hearts. Not live-tested yet. The Chronicles games share one EXE name, so select them by hand.
- **Compatibility check:** `python -m core.compat_check <folder>` reports whether a game is supported, unconfirmed, or unsupported before anything is installed. Read-only.
- **[`native_proxy/BUILDING.md`](native_proxy/BUILDING.md):** build guide with reference SHA-256 hashes.

### Fixed
- **Rollback always brings the original files back:** it could delete the game's own loader after antivirus had removed the proxy, and it lost the originals when LumaPlay was set up twice or a second engine was installed over the first. Setups are now undone one at a time, newest first. A dry run no longer replaces the real rollback record, a loader that a game update replaced is kept, and rollback still works after the Hub folder is renamed.
- **Light Proxy and side-load could erase achievements:** when another program had `achievements.json` open, they started an empty file. Every unlock also dropped names, descriptions, and progress. They now change only the new unlock, use the shared save lock, and try a failed save again.
- **RUNE and official Ubisoft Connect live watching** never recorded an unlock while the game was running. Only a sync after the game did.
- **Quick Play could use the wrong game's profile:** if the folder does not match the selected game, the Hub now asks first instead of saving unlocks for the other game.
- **Relocked achievements stay locked:** `Relock ID` and `Reset Game Unlocks` were undone at the next sync, because the Hub read the old event journal again.
- **Freeze or crash while a game loads:** `ach_core` could hang on a loader that forwards to another DLL, or crash with a packed loader, when the game loads it after the start. It also stays loaded until the game closes and no longer bypasses a crack that redirects Uplay calls.
- **Wrong game without IDs in `ach_core.ini`:** `ach_core` could take a neighbouring entry of `games_db.json` and save the unlocks for another game.
- **One unlock, one achievement:** the Hub follows an edited `[Map]` line and the key that `ach_core` already saved. Overrides from `mappings` are written to new `ach_core.ini` files, and events of another game in a nearby folder are skipped.
- **Editors:** the JSON editor saves into the game it was loaded from and refuses if the file has changed since. The INI editor keeps Arabic and accented letters.
- **`RecordOnlyAccepted` with `UPLAY_ACH_Write`:** this call reports success as `0`, so the option worked the wrong way round.
- **Smaller fixes:** Auto-Watch sees the DX11 EXE of Far Cry 3 and Blood Dragon, the optional log file applies only to the selected game, a damaged `games_db.json` no longer stops the Hub from starting, fetching a known game from Steam keeps its Uplay IDs and EXE, settings survive a briefly locked file, and `build_exe.ps1` refuses to delete a `dist` folder that holds user data.
- **Anti-cheat games are refused:** Quick Play and every setup button (`ach_core`, Light Proxy, LumaPlay) now stop when Easy Anti-Cheat or BattlEye is found. Before, only the compatibility check reported it.
- **Old `ach_core` builds showed READY:** Quick Play now shows UPDATE AVAILABLE and updates the game before starting it.
- **Your INI edits are kept:** reinstalling or updating no longer overwrites changes in `ach_core.ini` or `uplay_ach_map.ini`, and the previous file is saved in the `ini_history` backup folder.
- **Unlocks are retried:** if `ach_core` can write neither `achievements.json` nor its event journal, it tries again when the game repeats the unlock instead of ignoring it.
- **A damaged `achievements.json` stays in place:** `ach_core` used to move it away and start an empty one, so earlier achievements disappeared from Achievement Watcher. It now keeps one copy and leaves the file alone, like the Hub. New unlocks wait in the event journal until the file is repaired.
- **Endless `.corrupt-*` copies:** the Hub made a new copy of a damaged file every second while watching a game.
- **Escaped names in `achievements.json`:** `ach_core` now treats `\u0041` and `A` as the same name and no longer adds the achievement twice.
- **Achievements could be erased by `ach_core`:** when `WriteGSE=1` and another program had `achievements.json` open, the DLL treated the file as empty and overwrote it. It also dropped names and descriptions. It now changes only the new unlock and never overwrites a file it cannot read.
- **Lost `ach_core` unlocks:** the Hub now finds the event file when the game EXE is up to four folders below the selected folder. Splinter Cell: Blacklist (`src\SYSTEM`) showed READY, but its unlocks were not saved when the main game folder was selected.
- **Missing proxy exports:** added 6 Uplay R1 and 10 Uplay R2 forwarders. A game importing one of them could not start with the proxy installed. Found by shirow (Achievement Watcher Next).
- **MSVC build scripts** no longer stop on a harmless `vswhere.exe` message when run from a normal PowerShell window.
- **Game data:** added Uplay IDs `3088` and `4502` for South Park: The Fractured But Whole, and corrected one Assassin's Creed IV achievement title.

- **Unlocks after a Ubisoft DLL reload:** if a game unloads a Uplay DLL and loads it again, `ach_core` hooks it again. Before, later unlocks through that DLL could be missed.

### Changed
- **Shorter pause at an unlock:** `ach_core` no longer makes the game wait while the disk confirms the save. That now happens in the background, so only a power failure or Windows crash within a moment of the unlock could affect the file.
- **Fewer late notifications on slow PCs:** about 2 seconds after saving an unlock, `ach_core` renews the time of `achievements.json` once. Achievement Watcher Next ignores a change that it notices more than a second late, so it now gets a second chance. The content does not change.
- **`ach_core` saves unlocks itself:** new installs use `WriteGSE=1`, so notifications no longer depend on the Hub. The Hub stays as a backup, and both use a shared lock. Updating `ach_core` in a game switches it over.
- **Debug log limit:** the R1/R2 proxy and side-load log stops at 1 MiB and restarts with the next game session.
- **Reproducible native builds:** the same source and toolchain version now give byte-identical DLLs from any folder.

## [1.2.0] - 2026-12-15

### Added
- **`version.dll` Side-load IAT Hook for ALI213 (`uplay_r1_sideload32.dll` / `uplay_r1_sideload64.dll`):** Intercepts Uplay R1 achievement calls in the main executable's IAT without renaming or touching VMProtect-guarded ALI213 `uplay_r1_loader*.dll` binaries, while forwarding all 17 Windows `version.dll` exports lock-free to `System32\version.dll` and preserving original Uplay targets across external overlay re-hooks.
- **Persistent Atomic Rollback & On-Disk Smart Fallback (`deployment_manifest.json`):** Multi-game atomic rollback manifest surviving restarts, strict path-containment & symlink/junction guards during rollback, and deterministic 4-step rollback resolution (Session -> Exact Manifest -> On-Disk Smart Fallback -> Last-Game Manifest Fallback).
- **PII-Scrubbed Diagnostic Bug Report Bundle (`core/diagnostics.py`):** 1-click `Export Bug Report` ZIP with automated root-cause flags (`DB_MISMATCH` on last session, `FOREIGN_VERSION_DLL`, `AV_QUARANTINE_SUSPECT`, `SAVE_DIR_NOT_WRITABLE`), 512 KB line-aligned log tails, selected-game manifest filtering, and strict scrubbing of Windows user paths, emails, `SteamID64`, `COMPUTERNAME`, and `USERNAME`.
- **Unified `QuickPlayPlan` & Live-Tested Matrix (`TESTED_GAMES.md`):** Single-source Quick Play mode resolution across UI status bar, launcher, and diagnostics, plus CI artifact upload and live `x86` & `x64` native IAT hook smoke verification.

## [1.1.1] - 2026-12-14

### Added
- **In-Memory Detour Reclamation (`uplay_r1_proxy` & `uplay_r2_proxy`):** Detects external inline detours on achievement exports (e.g., side-loaded companion DLL hooks such as `binkw64.dll -> codex.dll`), reclaims achievement tracking atomically via `InterlockedCompareExchange64`, writes unlocks to `%APPDATA%\GSE Saves\<SteamAppId>\achievements.json`, and chains back to the original handler so existing savegames remain intact.
- **Native Proxy Hardening (N1–N4 & Unicode Paths):**
  - Per-thread `thread_local` RAII re-entrancy guard (`N1`) routing re-entrant calls directly to `orig` to prevent stack overflow.
  - Full Unicode wide-char Win32 APIs (`GetModuleFileNameW`, `SHGetFolderPathW`, `MoveFileExW` with retry) for non-ASCII / Arabic game directories and Windows usernames.
  - UTF-8 BOM (`EF BB BF`) support in `ReadGoldbergJson` and automatic quarantine of corrupt `achievements.json` via `MoveFileExW` to `.corrupt-<timestamp>` followed by clean recovery.
  - Explicit `SaveJsonStatus` (`Wrote` / `AlreadyEarned` / `Failed`) so `Wrote GSE Saves` is only logged after verified disk replacement.
  - Loader-Lock-safe early Win32 startup & reclaim-pass logging (`DLL loaded` / `Reclaim pass`) while keeping `LoadLibraryW(orig)` strictly lazy on the game's main thread.
  - Deferred second reclaim pass added to `uplay_r2_proxy` matching `uplay_r1_proxy`, plus reproducible build script [`native_proxy/build_proxies.ps1`](native_proxy/build_proxies.ps1).
- **Side-Loaded Detour Detection & Smart Routing:** `core/pe_detector.py` and `core/detector.py` detect side-loaded companion detours (including host DLLs directly exporting `?CODEX@@YAXXZ`) and route `Setup & Play Now (Auto)` to Light Proxy while still respecting strict signed-DLL executables (`watch_dogs.exe`).
- **Field-Verified Releases:** Live-tested on both `x64` side-loaded detour (`Assassin's Creed Rogue`) and `x86` Orbit+R1 (`Far Cry 3 v1.05`).

### Fixed
- **`core/proxy_deployer.py`:** Idempotent re-setup skips overwriting an identical-SHA proxy and preserves the original non-proxy backup so `Rollback` always restores the original game loader; updates stale `orig_loader` with backup when a newer non-proxy loader is present.
- **`core/save_vault.py`:** Safe `codex.ini` decoding (`utf-8-sig` with `cp1252`/`mbcs` fallback), exact `prefix` key matching, and strict path-traversal rejection via `resolve().is_relative_to(...)`.
- **`core/watch_runtime.py`:**
  - `ChangeCoalescer._run_loop` uses a `released` flag to prevent double `_running.discard(scope)` races on normal exit.
  - `BaselineCache` uses `replace_with_retry` with `fsync` and never advances its internal `_scopes` before disk persistence succeeds.
  - `UnlockEventGuard` updates its in-memory baseline (and tracks `_cleared_scopes` tombstones on `report_missing`) while logging a warning on disk failure so old unlocks are not re-emitted after the duplicate window. *Note: the `_cleared_scopes` tombstone is in-memory only when disk persistence fails permanently.*
- **`adapters/lumaplay.py`:** `parse_lumaplay_log()` flags 0-call `LumaPlay.log` sessions caused by side-loaded detours.
- **`games_db.json` & `core/tray_service.py`:** Corrected `Assassin's Creed Rogue` architecture metadata to `x64` and added missing `Any` typing import for CI lint compliance.

## [1.1.0] - 2026-12-11
- Centralized single version source (`core/version.py`), redacted Diagnostics ZIP export, GitHub Actions CI (`windows-latest`), SaveVault traversal guards & pre-restore snapshots, lossless INI encoding preservation, zero-copy `mmap` PE parsing, `queue.Queue` UI log pump, and Win32 fatal startup dialog.

## [1.0.1] - 2026-12-11
- Centralized atomic I/O (`flush` + `os.fsync` + `PermissionError` retry/backoff), corrupt-file quarantine for `achievements.json` / `hub_config.json` / `FileDeployer` manifests, Write-Ahead Journal + hash-mismatch auto-restore, `%LOCALAPPDATA%` fallback for read-only install directories, and Tray close guard.

## [1.0.0] - 2026-12-11
- Initial standalone `--onedir` release with Quick Play, Game Doctor, Light R1/R2 Proxies, LumaPlay Registry bridge, Save Vault, and Achievement Watcher integration.
