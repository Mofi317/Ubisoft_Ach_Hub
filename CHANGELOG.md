# Changelog

All notable changes to **Universal Ubisoft Achievements Hub** are documented in this file.

## [Unreleased]

### Fixed
- **Save Vault could set back the saves of other games:** it filled in the common folder of all games with a CODEX crack. It now prefers the folder of the selected game, never fills in a common one, and asks before it makes a snapshot of it.
- **A restore of saves that hit a file in use** left a mix of old and new saves. The saves are now put back as they were, and the message says so. An empty folder no longer gives an empty snapshot.
- **Restore Last Backup** replaced `achievements.json` with an older copy, and newer unlocks were gone. The present file is saved first, the question shows the date of the copy, and a second click brings the present file back.
- **The INI editor** kept only one backup, which the second save overwrote, and it could overwrite a file that had changed or was never loaded. It keeps every version now and refuses to save in these cases.
- **Settings and registered games were lost** if another program held `hub_config.json` while the Hub started. The Hub now leaves the file alone and says that it has to be started again.
- **A relocked achievement came back** with the next start if it was tracked with LumaPlay, Goldberg, Mini_Uplay, RUNE, or Ubisoft Connect. It stays locked until it is earned again.
- **Fetch from Steam with an API key** gave most games wrong Uplay IDs, for example 54 of 57 in Far Cry 4. It now takes the ID from the Steam name, like the way without a key. **If you added a game this way, fetch it again and repeat the setup.**
- **Read Cache for a game in the list** replaced its Steam names with bare numbers, so its next unlocks could not be recognized.
- **Start Live Watcher** could add the log of one game to another one. It asks now if the folder belongs to another game, and an optional log file is cleared when you select another game.
- **Games started from the packaged EXE** could load DLLs of the Hub, such as `VCRUNTIME140.dll`, instead of the ones of Windows (64-bit games only).
- **Quick Play with the Light Proxy engine** asked for LumaPlay in simple R1 games, which the Public package does not contain.
- **The bug report** could contain the Windows user name inside other folder names, for example `D:\name_games`.
- **RUNE:** an unlock was missed if the file was in use at that moment.
- **Deploy** said "Complete" although a file could not be copied, and the JSON editor said "Saved" in a dry run.

### Changed
- The package contains the license.

### Unchanged
- **All 8 DLLs are the same files as in 1.3.3.**

## [1.3.3] - 2026-12-26

### Added
- **Check Game Log suggests the next step:** if a method keeps bringing nothing, it names the next one that fits the game: `ach_core`, then the Light Proxy, and LumaPlay only as the last one for Uplay R1 games. It judges by what the DLL recorded over several sessions, says nothing if the method has worked before, and never changes anything by itself. The bug report contains the suggestion too.

### Fixed
- **Quick Play ignored a Light Proxy that you had installed yourself** and put `ach_core` on top of it. It now starts the game with the proxy. To go back, click Rollback Last Setup.
- **Rollback could delete the last copy of the game's own loader** if both the Hub's backup and the Light Proxy were gone, for example after the antivirus removed them. The preserved loader is now put back in its place, and it is never deleted while it is the only copy. If a file is blocked by another program, Rollback changes nothing and says so, and it reports success only if the right loader is back.
- **A Light Proxy whose original loader is missing was shown as ready.** Quick Play now offers to repair it from the backup, also after the Hub folder was moved and if the antivirus removed the proxy too, and Check Game Log names the missing file instead of telling you to start a new game.
- **Two games in one folder with different Ubisoft loaders:** a second Light Proxy setup replaced the loader behind the first one. It is refused now, before anything is changed.
- **The check whether a game accepts the Light Proxy** follows the game's DLLs through all levels, not only the first two.
- **Rollback after a repeated setup** no longer removes an `uplay_r1_orig64.dll` that was there before the Hub.
- **Check Game Log** no longer calls an achievement saved if only one of two save folders got it.
- **`ach_core`:** a save folder that stays blocked no longer keeps the other ones waiting; an achievement that the Hub saved first is no longer reported as lost; an achievement from `[ActionMap]` that could not be saved is in the journal, so the Hub can add it; extremely short loader functions and imports that another tool has redirected are left alone instead of being hooked in an unsafe way.

### Unchanged
- **The Light Proxy and side-load DLLs are the same files as in 1.3.0.** Only the two `ach_core` DLLs are new; they were live-tested in Far Cry 3 (x86) and Far Cry Primal (x64).

## [1.3.2] - 2026-12-26

### Added
- **Check Game Log explains why nothing was unlocked:** the DLL was never loaded, only a launcher ran, the game closed too early, the game sent no unlock, or the achievement was saved and only the popup is missing. For R2 games it also says if an empty `Ticket` may be the reason. It only explains and changes nothing. If the achievement was caught but could not be saved, it says so and shows the reason.
- **Better bug reports:** the exported report contains `ach_core.ini`, the exact Windows version, the state of Smart App Control (Windows 11 blocks DLLs without a signature while it is on), and what happened in the last session.
- **More Uplay IDs:** 28 IDs of the Steam, Russian, and Asian editions of 17 games, for example Assassin's Creed Revelations (59) and Far Cry 3 (101) on Steam. The bug report no longer calls them a mismatch.

### Fixed
- **Light Proxy no longer breaks games that cannot work with it:** setup now stops before it changes anything if the game checks the signature of Ubisoft's own loader (the Watch Dogs games, and games with the same error message), or if it needs a function that the proxy does not have. It points to `ach_core` instead.
- **Watch_Dogs could not be set up with the Public package:** Quick Play always wanted LumaPlay, which that package does not contain, even if `ach_core` was chosen in the settings. Without LumaPlay it now uses `ach_core`.
- **`ach_core` never saved an unlock if `achievements.json` was read-only,** as files copied from some packages are.
- **The log of `ach_core` had no size limit.** It now stops at 1 MiB like the log of the proxies, a new session always has room in it, and a game that reports the same finished actions again and again no longer fills it.
- **Check Game Log did not understand the log of a DLL without a `SteamAppId`** and gave a wrong reason. It now names the missing ID.
- **`ach_core` could miss unlocks in a game that loads both `uplay_r1_loader.dll` and `upc_r1_loader.dll`:** it hooked only the one that was loaded first. An unlock sent to the other one was lost if the game looked the function up at run time. Both are hooked now. Quick Play offers the new DLL for games that are already set up.

### Unchanged
- **The Light Proxy and side-load DLLs are the same files as in 1.3.0.** Only the two `ach_core` DLLs are new; they were live-tested in Far Cry 3 (x86) and Far Cry Primal (x64).

## [1.3.1] - 2026-12-25

### Added
- **Repair a damaged `achievements.json`:** the new **Repair File** button in the Bridge & Diagnostics tab keeps every achievement that can still be read for certain, even if the file was cut off by a power failure. It never guesses: achievements whose state is no longer clear are listed and left out. It asks first, keeps a copy of the damaged file, and then adds missing unlocks from the game's event journal. A damaged copy in `Goldberg SteamEmu Saves` is repaired too.
- **Valiant Hearts: The Great War** is live-tested with `ach_core` (Uplay R1, x86). [`TESTED_GAMES.md`](TESTED_GAMES.md) now starts with a summary by game.

### Fixed
- **JSON editor:** loading a damaged or locked `achievements.json` shows a message instead of doing nothing. For a damaged file it points to **Repair File**.

### Unchanged
- **The DLLs are the same files as in 1.3.0**, so a game that is already set up needs no new setup.

## [1.3.0] - 2026-12-25

### Added
- **`ach_core`, a new capture engine:** one DLL for Uplay R1 and R2 (x86 and x64) that sits beside the game as `version.dll`, `dinput8.dll`, or `ach_core.asi`. The game's Ubisoft loader is not renamed or replaced. Quick Play uses it by default.
  - It saves each unlock to `GSE Saves` itself, so notifications do not depend on the Hub. The Hub reads the same unlocks from an event journal as a backup.
  - It changes only the new unlock in `achievements.json`, never overwrites a file that it cannot read, and leaves a damaged file in place. If the file is in use, it saves the unlock in the background a moment later.
  - About 2 seconds after an unlock it renews the time of the file once. Achievement Watcher Next ignores a change that it notices more than a second late, so slow PCs get a second chance.
  - Live-tested with R1 in Far Cry 3 (x86), Far Cry Primal, and Assassin's Creed Rogue (x64), and with R2 in Scott Pilgrim vs. The World (x64).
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
- **Anti-cheat games are refused:** Quick Play and every setup button now stop when Easy Anti-Cheat or BattlEye is found.
- **Your INI edits are kept:** reinstalling no longer resets `uplay_ach_map.ini`, and the previous file is saved in the `ini_history` backup folder. `ach_core.ini` works the same way.
- **Editors:** the JSON editor saves into the game it was loaded from and refuses if the file has changed since. The INI editor keeps Arabic and accented letters.
- **Endless `.corrupt-*` copies:** the Hub made a new copy of a damaged file every second while watching a game.
- **Missing proxy exports:** added 6 Uplay R1 and 10 Uplay R2 forwarders. A game importing one of them could not start with the proxy installed. Found by shirow (Achievement Watcher Next).
- **Smaller fixes:** Auto-Watch sees the DX11 EXE of Far Cry 3 and Blood Dragon, the optional log file applies only to the selected game, a damaged `games_db.json` no longer stops the Hub from starting, fetching a known game from Steam keeps its Uplay IDs and EXE, settings survive a briefly locked file, and `build_exe.ps1` refuses to delete a `dist` folder that holds user data.
- **Game data:** added Uplay IDs `3088` and `4502` for South Park: The Fractured But Whole, and corrected one Assassin's Creed IV achievement title.

### Changed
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
