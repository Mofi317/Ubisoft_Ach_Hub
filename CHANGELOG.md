# Changelog

All notable changes to **Universal Ubisoft Achievements Hub** are documented in this file.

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
