# Maintainer handoff (v1.3.3)

For the next developer or AI assistant. State: 2026-12-26, branch `feat/wave1-v130`. User documentation is in
[`README.md`](README.md); every live test is in [`TESTED_GAMES.md`](TESTED_GAMES.md).

## 1. How an unlock travels

1. The game calls its Ubisoft loader (`UPLAY_ACH_EarnAchievement`, `UPLAY_ACH_Write`, `UPC_AchievementUnlock`, ...).
2. One capture engine sees the call:

   | Engine | Source | How it gets in | Toolchain |
   |---|---|---|---|
   | `ach_core` (default) | `ach_core/` | Extra DLL: `version.dll`, `dinput8.dll`, or `ach_core.asi`; hooks the loader in memory | MSVC |
   | Light Proxy R1 / R2 | `native_proxy/uplay_r*_proxy.cpp` | Replaces the loader, forwards to the renamed original | MinGW |
   | Side-load | `native_proxy/uplay_r1_sideload.cpp` | `version.dll` that patches imports; for ALI213 loaders | MinGW |
   | LumaPlay, RUNE, `.spool`, others | `adapters/` | The Hub reads what another tool wrote | Python |

3. The engine writes `%APPDATA%\GSE Saves\<SteamAppId>\achievements.json`. Achievement Watcher Next watches that folder.
4. `ach_core` also appends to `ach_core_events.jsonl` beside itself. `adapters/ach_core_events.py` reads it as a backup.

## 2. Where things are

| Task | File |
|---|---|
| Which setup Quick Play picks | `core/proxy_deployer.py`: `resolve_quick_play_plan` |
| Install, rollback, deployment records | `core/proxy_deployer.py`, `core/file_deployer.py`, `adapters/lumaplay.py` |
| Writing achievements from Python | `core/gse_writer.py` |
| Repairing a damaged achievements.json | `core/achievements_repair.py`, `GSESavesWriter.plan_repair` / `apply_repair` |
| Raw id to achievement name | `core/mapper.py`, `games_db.json`, `mappings/` |
| Hooks, module loading, process exit | `ach_core/ach_core_hooks.cpp`, `ach_core/ach_core_main.cpp` |
| Saving and journal in `ach_core` | `ach_core/ach_core_persistence.cpp`, `ach_core/ach_core_json.h` |
| Saving in the proxies | `native_proxy/proxy_save.h` (uses `ach_core_json.h`) |
| Window and buttons | `main.py` |

## 3. Rules that must not be broken

Each of these was a real bug or a decision after a live test.

**Saving**
- Never replace an `achievements.json` that could not be read. "Cannot open" is not "empty".
- Change only the new unlock. Keep names, progress, locked entries, and unknown fields.
- Every writer takes `.ach_write.lock` in the game's save folder first.
- A repair never unlocks anything by mistake. An entry counts only as far as it can be read without a gap from its own `{`;
  a block of zeros separates what stands on both sides. Without a clear `earned`, the entry is listed as doubtful and left
  out. An achievement that is locked or was relocked later is never taken from the Goldberg copy.
- Do not add fields to `achievements.json`; other programs read it. Relock times are in the Hub's own `relock_times.json`.
- A damaged file stays in place for `ach_core` and the Hub. Light Proxy moves it to `.corrupt-<time>`; that is intended.
- Achievement Watcher Next ignores a change that it handles more than 1000 ms after the file time. That is why
  `ach_core` renews the file time once after about 2 seconds.
- The game thread must not wait for the disk. The flush runs in the background.
- A save that is blocked for more than a second is made up for: `ach_core` tries again in a background thread, the proxies with
  the next unlock and when the game quits. Each folder counts for itself, so one that never works must not stop the others.
- "Locked" and "damaged" are different answers for every file of the Hub (`games_db.json`, `relock_times.json`, manifests,
  settings). Use `read_text_with_retry`, and set a file aside only if its content is damaged.

- A relocked achievement must not come back from an old source. Every adapter asks `_is_relocked`. LumaPlay and the `upc_r*.log` files have no times:
  there only what was present before the watcher started counts as old.
- Restoring anything saves the present file first. A restore of several files that is stopped puts back what it has replaced.
- Take Uplay IDs from the number in the Steam name, never from the position in a list. IDs have gaps.

**Hooks**
- Never call the Windows loader (`GetProcAddress` on a forwarded export, `LoadLibrary`) while `g_hookMtx` is held.
- Hook a Ubisoft module only after its `DllMain` has finished. Packed loaders contain no real code before that.
- The first scan can wait for a `DllMain` on another thread. So nothing may wait for the scan: it runs after the start-up
  `INIT_ONCE`, and the `version.dll` / `dinput8.dll` exports never wait for it.
- `ach_core` stays loaded until the process ends. At exit the hooks only pass calls through; nothing is torn down.
- If an import was already redirected by a crack, call the crack's function, not the real loader. A second redirected import with another
  target is left alone: one slot cannot serve two functions.
- The two-byte jump may only replace a first instruction of two bytes or more. A caller can already stand behind a one-byte one.
- Saving must not need the Windows loader lock: a `DllMain` on another thread may hold it and wait for our mutex. `test_save_writer.cpp`
  holds the lock and checks this. It passes on Windows 10 22H2, although `GetModuleHandleExW` is called under the mutex. Shell functions such as
  `SHGetFolderPathW` do need the lock, because they can load a DLL.
- Every loader name has its own slot (`ModuleSlot`), because a game can load `uplay_r1_loader` and `upc_r1_loader` together. Two
  copies of the same name share a slot: the second one waits until the first is unloaded.

**Setup**
- Refuse games with Easy Anti-Cheat or BattlEye in every setup path.
- Setups in one game are stacked: the older record is kept in `entry["previous"]`. Rollback undoes the newest first.
- A dry run changes nothing, including the rollback record. Looking at a damaged file for a repair must not create a copy of it.
- Keep the user's INI edits and save the previous file in `ini_history`.

- Never install the Light Proxy if the game checks the signature of its loader (`refuses_replaced_loader`) or imports a function
  that the proxy lacks (`missing_proxy_exports`): the game would not start.
- The loader that the Light Proxy keeps as `uplay_r*_orig*.dll` can be the last copy (`_needs_preserved_loader`): put it back before anything is
  removed, and never delete it while its place is empty or holds our proxy. Two proxies in one folder would share that name.
- Rollback opens every file it may replace first. A file that cannot be read looks like a file from a game update, and then the wrong one is deleted.
- The Hub never writes a `Ticket` into an R2 INI file. It explains the problem, and the player decides.

**Facts worth knowing**
- What players of similar tools report most is "everything is set up and nothing unlocks". `explain_missing_unlocks` answers that
  from the log. Add a reason there when a new one turns up.
- `suggest_next_step` names another method only after several quiet sessions in the log. What the files show (`methods_to_try`) is only a hint:
  Valiant Hearts works with `ach_core`, although its protected EXE hides the achievement functions.
- `UPLAY_ACH_Write` returns `0` for success, `1` for refused, `2` for no answer. `UPLAY_ACH_EarnAchievement` returns a C `bool`.
- The proxies in the Public package are the MinGW builds. The MSVC R1 proxies are an alternative with version info and use
  the same file names, so the last build script that ran decides what is in `runtime/proxy`.

## 4. Build and test

[`native_proxy/BUILDING.md`](native_proxy/BUILDING.md) has the toolchains and the reference hashes. Order for a full check:

```powershell
.\native_proxy\build_proxies.ps1
.\ach_core\tests\build_and_run_harness.ps1      # builds ach_core into runtime\proxy and runs its native tests
$env:REQUIRE_NATIVE_TESTS = "1"                 # with mingw32\bin and ucrt64\bin on PATH
python -m pytest -q
```

- Builds are reproducible. A different hash means different source, flags, or compiler. Update the tables in `BUILDING.md`.
- `test_save_writer.exe` in the harness fails above 20 ms median save time. Measure on an idle PC.
- `test_late_loading.exe` covers hangs and crashes with loaders that are loaded late. They depend on timing, so it runs each case several times.
- The proxies always save to the real `%APPDATA%`, whatever the environment says. Tests of the DLLs must keep `WriteGSE=0` and use `CustomJsonDir`.
- A fix needs a test that fails without it. `tests/test_v130_bug_hunt.py` shows how to drive the real button handlers without a window.

**Live test:** close the game and back up its files. Remove the entry from `achievements.json`, remove `ach_core_events.jsonl`
beside the DLL, and remove `steam_cache\data\<SteamAppId>.db` of Achievement Watcher Next. Then restart Achievement Watcher Next.
Without the last two steps it still counts the achievement as known and shows nothing. Afterwards compare `uplay_ach_debug.log`,
the journal, the save file, and the `notification.log` of Achievement Watcher Next.

## 5. Release checklist

1. Version: `core/version.py`, `version_info.txt`, `native_proxy/proxy_version.rc`, `README.md`, `build_exe.ps1`, `Ubisoft_Ach_Hub.spec`.
2. `CHANGELOG.md`: a section `## [x.y.z] - date`. It becomes the text of the release page, so write it for users.
   `python tools/release_notes.py vx.y.z notes.md` shows the result.
3. Rebuild the DLLs, update `BUILDING.md`, and run the full check above. Test the final DLLs in a real game.
4. Push to `beta`. This runs the CI job "Public Release Build Smoke Test", which feature branches skip.
5. Build the package with `.\build_exe.ps1 -Mode public` (MinGW R1 proxies in `runtime\proxy`), start the EXE once from the
   extracted ZIP, and run `python tools/check_package.py dist\Ubisoft_Ach_Hub_vx.y.z_Public.zip`. It must say that all DLLs are
   the tested ones. **This ZIP is the one that gets published.**
6. Merge into `main` and push the tag `vx.y.z`. CI builds and tests everything again and prepares a **draft** release with the
   text from `CHANGELOG.md` (`tools/draft_release.sh`).
7. Open the draft on the Releases page. If it has no files, add the ZIP and `SHA256SUMS.txt` from step 5. Compare the SHA-256 that
   GitHub shows, and click **Publish release**. Then download the public ZIP and compare it again.

**Why the draft usually has no files:** the compilers on GitHub are often newer than ours and make other DLLs from the same
source. They pass the native tests, but nobody has used them in a game. For v1.3.1 the draft held such a ZIP, and it was replaced
by hand before publishing. Now the ZIP from CI is attached only if its 8 DLLs match the tables in `native_proxy/BUILDING.md`.

If the job of a tag runs again, it replaces the draft, but it never replaces a draft with files by one without. If the tag was
moved, delete the draft first. A published release is never changed: then the job fails unless the files are the same.

## 6. Open points

- **Far Cry 3, 2026-12-25:** Windows noted one short hang (`AppHangTransient`) shortly before the game was closed, long after the unlock. Old and
  new DLL are both idle at that point in an isolated test, and the PC (8 GB) was very short of memory: the likely cause, not proven. It did not come back in the test of 2026-12-26. If it returns
  on a PC with free memory, compare a session without `ach_core`.
- **Smart App Control of Windows 11** blocks our unsigned EXE and DLLs, without an exception for single programs. Only a signature helps.
  SignPath Foundation signs open-source projects for free, but its terms exclude software that circumvents security measures of its
  environment, so ask them first whether a DLL that hooks a game loader is acceptable.
- **Hydra Launcher** reads `GSE Saves\<SteamAppId>\achievements.json` and matches Steam names, so it should show our unlocks. Read in its
  source (`crates/hydra-core/src/achievement_files.rs`), not tried.
- **R2 with `ach_core`** has one live test (Scott Pilgrim vs. The World, `uplay_r2_loader64.dll`). The newer `upc_r2_loader64.dll` and larger games are not tested yet.
- **Watch_Dogs and Splinter Cell: Blacklist** are recorded as partial with older builds. Test them again. Players report that
  LumaPlay, which Quick Play chooses for Watch_Dogs if it is there, no longer works on Windows 11 24H2. Without LumaPlay (Public
  package) Quick Play uses `ach_core`, which has not been tested alone in this game.
- **Assassin's Creed Revelations, Steam build of March 2024,** loads `upc_r1_loader.dll` and `uplay_r1_loader.dll`. `ach_core` hooks
  both, but nobody has tried it in the game.
- Of the 8 games added in 1.3.0, only Valiant Hearts is live-tested.
- An unlock sent from inside another Uplay call is recorded by `ach_core` for R2 only. The R1 hooks still skip it, and so does the R2 Light Proxy
  (`uplay_r2_proxy.cpp`, both checks for a nested call): if the loader calls back inside `UPC_AchievementUnlock` and the game sends the next unlock
  there, only the first one is saved (reproduced with a stub loader). Fix: the rule of `ach_core`, skip only a nested call with the same ID.
- `ach_core`, found on 2026-12-26 and reproduced outside a game: if the EXE delay-loads its Ubisoft loader, and something loads and frees that
  loader before the first call, `UPLAY_Start` never reaches it. No game is known that does this. Fix in `PatchThunkPairTableLocked`: leave
  delay-load entries that are not resolved yet alone (`if (pointsToInternalDelayStub) continue;`). Tried with MinGW only.
- The proxies read `achievements.json` again for every repeated unlock (5 to 8 ms, measured on a busy PC), and their log fills up. `ach_core` remembers
  what it saved. Fix: a set of names that all targets have saved in this session.
- These three need new DLLs, so also the native harness and a live test. The 8 DLLs of v1.3.3 are unchanged.
- `core/uplay_catalogue.py` lists Uplay ID 1182 for Assassin's Creed Rogue (Steam), `games_db.json` has 1187 only. Not checked which one is right.
- The three Assassin's Creed Chronicles games have no EXE name in `games_db.json`, so Auto-Detect does not recognize them.
- The package has the license of the project, but not yet the notices of the libraries in `_internal` (Python, Tcl/Tk, OpenSSL, CustomTkinter, ...).
- If the application folder is read-only, the Hub keeps its first copy of `games_db.json` after an update. Merging the shipped
  file was rejected, because it would bring back games that the user removed.
- **Repair File** cannot see text that is missing without a trace, for example after a slip in an editor that joins two
  entries, or a name that lost a character. A title that belongs to another achievement gives it away, but `ach_core` writes no
  titles. That is why the question lists the achievements first.
- **Repair File** leaves out an unlock if the damage is before `earned` in its entry. The Hub sorts the fields, so there a wrong
  character in a description is enough. The journal of `ach_core` brings it back; the proxies have no journal.
- The proxies copy over `achievements.json` if swapping the file fails five times. A power failure in that moment could damage the file, but
  without the copy the unlock would be lost, because the proxies have no journal. `ach_core` never copies.
- Unlocks are flushed to disk a moment after the save. A power failure in that moment can lose the newest one.
- `ach_core_version.rc` has its own version number (2.0.0.0), independent of the Hub.
