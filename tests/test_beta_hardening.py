"""Regression tests for beta branch security, watch_runtime, and proxy deployment fixes."""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
import threading
import tkinter as tk
import unittest
from pathlib import Path
from typing import Optional, Tuple
from unittest import mock

import main as app_main
from core.file_deployer import compute_sha256
from core.pe_detector import inspect_game_folder
from core.proxy_deployer import (
    PROXY_MARKER_EXPORT,
    deploy_r1_proxy,
    is_universal_proxy_dll,
    rollback_r1_proxy,
)
from core.save_vault import detect_save_folders
from core.watch_runtime import BaselineCache, ChangeCoalescer, UnlockEventGuard
from tests.test_pe_detector import _build_synthetic_pe


class _ObservableRunningSet(set):
    """Set wrapper that records discard count and optionally triggers a hook right after discard."""

    def __init__(self) -> None:
        super().__init__()
        self.discard_calls: list[str] = []
        self.after_first_discard: callable | None = None
        self._hook_fired = False

    def discard(self, element: str) -> None:  # type: ignore[override]
        self.discard_calls.append(element)
        super().discard(element)
        if not self._hook_fired and self.after_first_discard is not None:
            self._hook_fired = True
            hook = self.after_first_discard
            hook()


def _require_native_tests() -> bool:
    return os.environ.get("REQUIRE_NATIVE_TESTS", "").strip().lower() in ("1", "true", "yes")


def _find_mingw32_gpp() -> Optional[Path]:
    """Discover 32-bit MinGW g++ portably across GitHub Actions (setup-msys2) and local MSYS2."""
    which_i686 = shutil.which("i686-w64-mingw32-g++")
    if which_i686:
        p = Path(which_i686)
        if p.is_file():
            return p
    candidates = []
    msys_root = os.environ.get("MSYS2_ROOT", "").strip()
    if msys_root:
        candidates.append(Path(msys_root) / "mingw32" / "bin" / "g++.exe")
        candidates.append(Path(msys_root) / "mingw32" / "bin" / "i686-w64-mingw32-g++.exe")
    candidates.append(Path(r"C:\msys64\mingw32\bin\g++.exe"))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _find_mingw64_tools() -> Optional[Tuple[Path, Path]]:
    """Discover 64-bit MinGW g++ and dlltool portably across GitHub Actions (setup-msys2) and local MSYS2."""
    roots = []
    msys_root = os.environ.get("MSYS2_ROOT", "").strip()
    if msys_root:
        roots.extend([Path(msys_root) / "ucrt64" / "bin", Path(msys_root) / "mingw64" / "bin"])
    roots.extend([Path(r"C:\msys64\ucrt64\bin"), Path(r"C:\msys64\mingw64\bin")])
    for rdir in roots:
        gpp = rdir / "g++.exe"
        dlltool = rdir / "dlltool.exe"
        if gpp.is_file() and dlltool.is_file():
            return gpp, dlltool
    which_x64 = shutil.which("x86_64-w64-mingw32-g++")
    if which_x64:
        gpp = Path(which_x64)
        cand_dt = gpp.parent / "dlltool.exe"
        which_dt = str(cand_dt) if cand_dt.is_file() else (shutil.which("x86_64-w64-mingw32-dlltool") or shutil.which("dlltool"))
        if gpp.is_file() and which_dt and Path(which_dt).is_file():
            return gpp, Path(which_dt)
    return None


class TestBetaHardening(unittest.TestCase):
    # --- Item 2: SaveVault codex.ini encoding, exact key match & path traversal guard ---

    def test_codex_ini_rejects_path_traversal_and_absolute_prefixes(self) -> None:
        malicious_values = [
            r"..\..\Windows",
            "../outside",
            r"C:\Windows\System32",
            r"\Users\Public",
            "sub/nested",
            r"sub\nested",
            "..",
            ".",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_appdata = root / "AppData" / "Roaming"
            codex_root = fake_appdata / "uplay" / "CODEX" / "Saves"
            codex_root.mkdir(parents=True)

            for idx, bad_pref in enumerate(malicious_values):
                gdir = root / f"game_{idx}"
                gdir.mkdir()
                (gdir / "codex.ini").write_text(f"[global]\nprefix={bad_pref}\n", encoding="utf-8")
                detected = detect_save_folders({"uplay_ids": ["934"]}, game_dir=gdir, appdata_root=fake_appdata)
                for entry in detected:
                    self.assertNotIn(bad_pref, entry.label)
                    if "CODEX" in entry.label:
                        self.assertTrue(
                            entry.path.resolve().is_relative_to(codex_root.resolve()),
                            f"Escaped CODEX saves root: {entry.path}",
                        )

    def test_codex_ini_exact_key_match_utf8_arabic_and_cp1252_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_appdata = root / "AppData" / "Roaming"
            arabic_save = fake_appdata / "uplay" / "CODEX" / "Saves" / "لعبة"
            arabic_save.mkdir(parents=True)

            gdir_utf8 = root / "ArabicGame"
            gdir_utf8.mkdir()
            (gdir_utf8 / "codex.ini").write_bytes(
                "[global]\nprefix_backup = ShouldBeIgnored\nprefix2 = AlsoIgnored\n  prefix = لعبة  \n".encode(
                    "utf-8-sig"
                )
            )
            detected_ar = detect_save_folders({"uplay_ids": []}, game_dir=gdir_utf8, appdata_root=fake_appdata)
            codex_ar = [d for d in detected_ar if "CODEX" in d.label]
            self.assertEqual(len(codex_ar), 1)
            self.assertEqual(codex_ar[0].label, "AppData uplay CODEX Saves (لعبة)")
            self.assertTrue(codex_ar[0].exists)

            # CP1252 high-byte non-UTF-8 fallback
            gdir_cp1252 = root / "LegacyAnsiGame"
            gdir_cp1252.mkdir()
            (gdir_cp1252 / "codex.ini").write_bytes(
                b"; \x93CODEX\x94\r\n[global]\r\nprefix=AssassinsCreedRogue\r\n"
            )
            detected_cp = detect_save_folders({"uplay_ids": []}, game_dir=gdir_cp1252, appdata_root=fake_appdata)
            codex_cp = [d for d in detected_cp if "AssassinsCreedRogue" in d.label]
            self.assertEqual(len(codex_cp), 1)

    # --- Item 3: watch_runtime.py (C3 ChangeCoalescer + C4 BaselineCache / UnlockEventGuard) ---

    def test_change_coalescer_single_discard_prevents_resubmit_race(self) -> None:
        coalescer = ChangeCoalescer()
        obs_running = _ObservableRunningSet()
        coalescer._running = obs_running  # type: ignore[assignment]

        second_ran = threading.Event()
        overlap_detected = False
        active_in_scope = 0
        scope_lock = threading.Lock()

        def _second_cb() -> None:
            nonlocal overlap_detected, active_in_scope
            with scope_lock:
                active_in_scope += 1
                if active_in_scope > 1:
                    overlap_detected = True
            self.assertTrue(coalescer.is_active("rogue"))
            with scope_lock:
                active_in_scope -= 1
            second_ran.set()

        # Simulate Thread B calling submit("rogue", _second_cb) in the exact window right after
        # Worker A's normal loop exit discards "rogue" and BEFORE Worker A's `finally` block runs!
        # Because _hook runs inside `with self._lock:`, spawn Thread B asynchronously so it acquires
        # `self._lock` immediately upon Worker A releasing `self._lock` before entering `finally`.
        resubmit_started = threading.Event()

        def _on_first_discard() -> None:
            def _resubmitter() -> None:
                resubmit_started.set()
                started_new = coalescer.submit("rogue", _second_cb)
                self.assertTrue(started_new)

            t = threading.Thread(target=_resubmitter, daemon=True)
            t.start()

        obs_running.after_first_discard = _on_first_discard

        def _first_cb() -> None:
            nonlocal active_in_scope
            with scope_lock:
                active_in_scope += 1
            with scope_lock:
                active_in_scope -= 1

        self.assertTrue(coalescer.submit("rogue", _first_cb))
        self.assertTrue(second_ran.wait(timeout=3.0))
        self.assertTrue(coalescer.wait_idle(timeout=3.0))
        self.assertFalse(overlap_detected)
        # Exactly 2 workers ran sequentially -> exactly 2 discard calls total (1 per worker, never 2 per worker!)
        self.assertEqual(obs_running.discard_calls, ["rogue", "rogue"])
        self.assertFalse(coalescer.is_active("rogue"))

    def test_baseline_cache_retries_and_does_not_advance_memory_before_disk_save(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "baseline.json"
            cache = BaselineCache(cache_file)

            # 1. Transient PermissionError (WinError 32) succeeds via replace_with_retry
            real_replace = Path(tmp)  # unused marker
            del real_replace
            import os as _os

            orig_os_replace = _os.replace
            attempts = {"count": 0}

            def _flaky_replace(src: Path, dst: Path) -> None:
                attempts["count"] += 1
                if attempts["count"] <= 2:
                    err = PermissionError("Sharing violation")
                    err.winerror = 32  # type: ignore[attr-defined]
                    raise err
                orig_os_replace(src, dst)

            with mock.patch("core.atomic_io.os.replace", side_effect=_flaky_replace), mock.patch(
                "core.atomic_io.time.sleep"
            ):
                cache.set_baseline("ac_rogue", ["001", "002"])

            self.assertEqual(attempts["count"], 3)
            self.assertEqual(cache.get_baseline("ac_rogue"), {"001", "002"})

            # 2. Persistent disk failure: memory state MUST NOT advance, and UnlockEventGuard.evaluate() MUST NOT crash
            guard = UnlockEventGuard(baseline_cache=cache)
            with mock.patch(
                "core.watch_runtime.replace_with_retry",
                side_effect=PermissionError("Disk write locked permanently"),
            ):
                with self.assertRaises(PermissionError):
                    cache.set_baseline("ac_rogue", ["001", "002", "999"])

                # Cache memory must remain at {"001", "002"} (never advanced to "999"!)
                self.assertEqual(cache.get_baseline("ac_rogue"), {"001", "002"})

                # UnlockEventGuard.evaluate() logs warning and returns evaluation instead of raising!
                with self.assertLogs("core.watch_runtime", level=logging.WARNING) as cm:
                    ev = guard.evaluate("ac_rogue", ["001", "002", "003"])
                self.assertEqual(ev.newly_unlocked, ("003",))
                self.assertTrue(any("BaselineCache persistence failed" in ln for ln in cm.output))
                # Disk-backed BaselineCache itself was NOT advanced while persistence failed
                self.assertNotIn("003", cache.get_baseline("ac_rogue") or set())

    def test_unlock_event_guard_updates_in_memory_baseline_preventing_reemit_after_dup_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "baseline.json"
            cache = BaselineCache(cache_file)
            fake_now = {"t": 100.0}
            guard = UnlockEventGuard(
                baseline_cache=cache,
                duplicate_window_ms=15000,
                clock=lambda: fake_now["t"],
            )

            with mock.patch(
                "core.watch_runtime.replace_with_retry",
                side_effect=PermissionError("Persistent disk write lock"),
            ):
                # Initial sighting while disk save fails: emits ("1", "2") once, logs warning, updates in-memory baseline
                with self.assertLogs("core.watch_runtime", level=logging.WARNING) as cm1:
                    ev1 = guard.evaluate("fc3", ["1", "2"])
                self.assertEqual(ev1.newly_unlocked, ("1", "2"))
                self.assertTrue(any("BaselineCache persistence failed" in ln for ln in cm1.output))
                self.assertIsNone(cache.get_baseline("fc3"))

                # Advance clock well past the 15s duplicate suppression window (+30s)
                fake_now["t"] += 30.0
                ev2 = guard.evaluate("fc3", ["1", "2"])
                self.assertEqual(ev2.newly_unlocked, (), "Must not re-emit old unlocks after dup window expires!")

                # New achievement "3" unlocks while disk save STILL fails: emits ONLY ("3",)
                with self.assertLogs("core.watch_runtime", level=logging.WARNING) as cm3:
                    ev3 = guard.evaluate("fc3", ["1", "2", "3"])
                self.assertEqual(ev3.newly_unlocked, ("3",))
                self.assertTrue(any("BaselineCache persistence failed" in ln for ln in cm3.output))

                # Advance clock another +30s past duplicate window: "1", "2", and "3" stay suppressed in memory!
                fake_now["t"] += 30.0
                ev4 = guard.evaluate("fc3", ["1", "2", "3"])
                self.assertEqual(ev4.newly_unlocked, ())

    def test_unlock_event_guard_cleared_scope_tombstone_prevents_stale_cache_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "baseline.json"
            cache = BaselineCache(cache_file)
            guard = UnlockEventGuard(
                baseline_cache=cache,
                reset_confirm_ms=0,
            )
            # 1. Successfully seed and persist baseline to disk
            guard.seed_baseline("ac_rogue", ["1", "2"])
            self.assertEqual(cache.get_baseline("ac_rogue"), {"1", "2"})

            # 2. Simulate disk failure during report_missing clear
            with mock.patch(
                "core.watch_runtime.replace_with_retry",
                side_effect=PermissionError("Disk locked during clear"),
            ):
                with self.assertLogs("core.watch_runtime", level=logging.WARNING) as cm_clr:
                    cleared = guard.report_missing("ac_rogue")
                self.assertTrue(cleared)
                self.assertTrue(any("BaselineCache clear failed" in ln for ln in cm_clr.output))
                # Disk cache still holds stale {"1", "2"}, but guard MUST return None via _cleared_scopes tombstone!
                self.assertEqual(cache.get_baseline("ac_rogue"), {"1", "2"})
                self.assertIsNone(guard._get_baseline_locked("ac_rogue"))

                # 3. evaluate() with the same IDs treats them as first sighting (not suppressed by stale cache!)
                with self.assertLogs("core.watch_runtime", level=logging.WARNING):
                    ev = guard.evaluate("ac_rogue", ["1", "2"])
                self.assertEqual(ev.newly_unlocked, ("1", "2"))
                self.assertNotIn("ac_rogue", guard._cleared_scopes)

    # --- Item 4: Proxy C1, C2, P2 (Watch Dogs + detour), and P1 (host DLL ?CODEX@@YAXXZ) ---

    def test_proxy_setup_twice_skips_same_sha_and_rollback_restores_original_loader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "Game"
            proxy_dir = root / "ProxyRuntime"
            bkp_dir = root / "Backups"
            game_dir.mkdir()
            proxy_dir.mkdir()

            (game_dir / "ACC.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    static_imports={
                        "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"]
                    },
                )
            )
            orig_bytes = _build_synthetic_pe(
                arch="x64",
                is_dll=True,
                static_imports={"KERNEL32.dll": ["LoadLibraryW"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                cert_signer="Ubisoft Entertainment SA",
            )
            loader_path = game_dir / "uplay_r1_loader64.dll"
            loader_path.write_bytes(orig_bytes)
            orig_sha = compute_sha256(loader_path)

            proxy_bytes = _build_synthetic_pe(
                arch="x64",
                is_dll=True,
                static_imports={"KERNEL32.dll": ["LoadLibraryW"]},
                exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit", PROXY_MARKER_EXPORT],
            )
            (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(proxy_bytes)

            game_meta = {
                "slug": "ac_rogue",
                "name": "Assassin's Creed Rogue",
                "steam_appid": "311560",
                "key_prefix": "ACRogue_Ach_",
                "achievements": {"1": {"api": "ACRogue_Ach_1"}},
            }

            rep1 = deploy_r1_proxy(game_meta, game_dir, proxy_runtime_dir=proxy_dir, backup_root=bkp_dir)
            self.assertTrue(rep1.ok, rep1.errors)
            self.assertTrue(is_universal_proxy_dll(loader_path))

            # Second setup ("Setup مرتين ثم Rollback")
            rep2 = deploy_r1_proxy(game_meta, game_dir, proxy_runtime_dir=proxy_dir, backup_root=bkp_dir)
            self.assertTrue(rep2.ok, rep2.errors)
            self.assertTrue(any(d.status == "skipped" for d in rep2.deployments))

            # Rollback using rep2 MUST restore the original non-proxy loader and clean up proxy files!
            errors = rollback_r1_proxy(rep2)
            self.assertEqual(errors, [])
            self.assertFalse(is_universal_proxy_dll(loader_path))
            self.assertEqual(compute_sha256(loader_path), orig_sha)
            self.assertFalse((game_dir / "uplay_r1_orig64.dll").exists())
            self.assertFalse((game_dir / "uplay_ach_map.ini").exists())

    def test_proxy_setup_updates_stale_orig_loader_with_backup_when_non_proxy_differs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "GameC2"
            proxy_dir = root / "ProxyRuntime"
            bkp_dir = root / "Backups"
            game_dir.mkdir()
            proxy_dir.mkdir()

            (game_dir / "ACC.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    static_imports={"uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"]},
                )
            )
            stale_orig_bytes = _build_synthetic_pe(
                arch="x64",
                is_dll=True,
                exports=["UPLAY_Startup"],
            )
            newer_loader_bytes = _build_synthetic_pe(
                arch="x64",
                is_dll=True,
                exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                cert_signer="Ubisoft Entertainment SA",
            )
            orig_path = game_dir / "uplay_r1_orig64.dll"
            loader_path = game_dir / "uplay_r1_loader64.dll"
            orig_path.write_bytes(stale_orig_bytes)
            loader_path.write_bytes(newer_loader_bytes)
            stale_sha = compute_sha256(orig_path)
            newer_sha = compute_sha256(loader_path)
            self.assertNotEqual(stale_sha, newer_sha)

            (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", PROXY_MARKER_EXPORT],
                )
            )
            game_meta = {
                "slug": "ac_rogue",
                "name": "Assassin's Creed Rogue",
                "steam_appid": "311560",
                "key_prefix": "ACRogue_Ach_",
                "achievements": {"1": {"api": "ACRogue_Ach_1"}},
            }

            rep = deploy_r1_proxy(game_meta, game_dir, proxy_runtime_dir=proxy_dir, backup_root=bkp_dir)
            self.assertTrue(rep.ok, rep.errors)
            # uplay_r1_orig64.dll updated to newer non-proxy loader, and stale copy backed up!
            self.assertEqual(compute_sha256(orig_path), newer_sha)
            self.assertTrue(any(b.sha256 == stale_sha for b in rep.backups))

    def test_detect_side_loaded_detour_on_host_dll_exporting_codex_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gdir = Path(tmp) / "HostExportGame"
            gdir.mkdir()
            (gdir / "Game.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    static_imports={
                        "binkw64.dll": ["BinkOpen"],
                        "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"],
                    },
                )
            )
            # Host DLL itself exports ?CODEX@@YAXXZ directly without importing an external codex.dll
            (gdir / "binkw64.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    exports=["BinkOpen", "?CODEX@@YAXXZ"],
                )
            )
            insp = inspect_game_folder(gdir)
            self.assertEqual(insp.side_loaded_detours, ["binkw64.dll"])

    def test_watch_dogs_with_sideloaded_detour_uses_lumaplay_not_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gdir = Path(tmp) / "WatchDogs"
            gdir.mkdir()
            (gdir / "watch_dogs.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    static_imports={
                        "binkw64.dll": ["BinkOpen"],
                        "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"],
                    },
                )
            )
            (gdir / "binkw64.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    static_imports={"codex.dll": ["?CODEX@@YAXXZ"]},
                    exports=["BinkOpen"],
                )
            )
            (gdir / "codex.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    exports=["?CODEX@@YAXXZ"],
                )
            )
            insp = inspect_game_folder(gdir)
            self.assertEqual(insp.side_loaded_detours, ["binkw64.dll -> codex.dll"])

            # Verify _setup_and_play_lumaplay and _one_click_setup_lumaplay respect strict_sig (watch_dogs.exe)
            dummy_app = app_main.UbisoftAchHubGUI.__new__(app_main.UbisoftAchHubGUI)
            dummy_root = tk.Tk()
            dummy_root.withdraw()
            try:
                dummy_app.root = dummy_root
                dummy_app.game_dir_var = tk.StringVar(master=dummy_root, value=str(gdir))
                dummy_app.dry_run_var = tk.BooleanVar(master=dummy_root, value=True)
                dummy_app.selected_adapter_var = tk.StringVar(master=dummy_root, value="LumaPlay (R1)")
                dummy_app.gse_root_var = tk.StringVar(master=dummy_root, value=str(Path(tmp) / "GSE"))
                dummy_app.games = [
                    {
                        "slug": "watch_dogs",
                        "name": "Watch_Dogs",
                        "exe": "watch_dogs.exe",
                        "steam_appid": "243470",
                        "uplay_ids": ["274"],
                        "achievements": {},
                    }
                ]
                dummy_app._current_game = lambda: dummy_app.games[0]  # type: ignore[assignment]
                dummy_app._log_threadsafe = lambda _msg: None  # type: ignore[assignment]
                dummy_app.runtime_paths = None  # type: ignore[assignment]
                dummy_app._watch_thread = None

                fake_lp_launcher = gdir / "LumaPlay_x64.exe"
                fake_lp_launcher.write_bytes(b"MZ")
                fake_lp_report = mock.MagicMock(
                    ok=True,
                    dry_run=False,
                    launcher_exe=fake_lp_launcher,
                    inspection=insp,
                    loader_selection=None,
                    reused_existing_clean_loader=True,
                    ini_path=gdir / "LumaPlayFiles" / "LumaPlay.ini",
                    uplay_game_id="274",
                    backups=[],
                    warnings=[],
                )

                with mock.patch.object(
                    dummy_app, "_one_click_setup_r1_proxy"
                ) as mock_proxy, mock.patch(
                    "main.deploy_lumaplay_runtime", return_value=fake_lp_report
                ) as mock_deploy_lp, mock.patch.object(
                    dummy_app, "_sync_existing"
                ), mock.patch.object(
                    dummy_app, "_start_watcher"
                ), mock.patch.object(
                    dummy_app, "_launch_executable"
                ) as mock_launch, mock.patch("main.messagebox.showinfo"):
                    dummy_app._setup_and_play_lumaplay()

                mock_proxy.assert_not_called()
                mock_deploy_lp.assert_called_once()
                mock_launch.assert_called_once_with(fake_lp_launcher, fake_lp_launcher.parent)
            finally:
                dummy_root.destroy()

    # --- Native C++ Proxy Tests (N1 Re-entrancy, BOM/Quarantine, Atomic Reclaim, Early Log) ---

    def _skip_or_fail_native(self, reason: str) -> None:
        if _require_native_tests():
            self.fail(f"REQUIRE_NATIVE_TESTS=1: {reason}")
        self.skipTest(reason)

    def test_native_proxies_early_log_bom_and_corrupt_json_quarantine(self) -> None:
        import json
        import subprocess
        import sys
        from core.proxy_deployer import parse_proxy_log

        repo_root = Path(__file__).resolve().parent.parent
        r1_proxy = repo_root / "runtime" / "proxy" / "uplay_r1_proxy64.dll"
        r2_proxy = repo_root / "runtime" / "proxy" / "uplay_r2_proxy64.dll"
        if not (r1_proxy.is_file() and r2_proxy.is_file()):
            self._skip_or_fail_native("Compiled x64 native proxy DLLs not present")

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "ألعاب_اختبار"
            tdir.mkdir(parents=True)
            out_gse = tdir / "gse_out"
            out_gse.mkdir()

            shutil.copy2(r1_proxy, tdir / "uplay_r1_loader64.dll")
            (tdir / "uplay_ach_map.ini").write_text(
                f"[Settings]\nSteamAppId = 311560\nKeyPrefix = ACRogue_Ach_\n"
                f"WriteGSE = 0\nWriteGoldberg = 0\nCustomJsonDir = {out_gse}\nDebugLog = 1\n\n"
                "[Map]\n1 = ACRogue_Ach_1\n2 = ACRogue_Ach_2\n3 = ACRogue_Ach_3\n4 = ACRogue_Ach_4\n",
                encoding="utf-8",
            )

            # 1. Early load log WITHOUT calling any UPLAY_* function
            log_file = tdir / "uplay_ach_debug.log"
            subprocess.check_call(
                [
                    sys.executable,
                    "-c",
                    "import ctypes, os, sys, time; dll = ctypes.WinDLL(sys.argv[1]); "
                    "[time.sleep(0.025) for _ in range(40) if not os.path.isfile(sys.argv[2])]",
                    str(tdir / "uplay_r1_loader64.dll"),
                    str(log_file),
                ]
            )
            self.assertTrue(log_file.is_file(), "Early load log should exist before any UPLAY_* call")
            log_txt = log_file.read_text(encoding="utf-8")
            self.assertIn("DLL loaded: Self=uplay_r1_loader64.dll", log_txt)
            self.assertIn("Orig=uplay_r1_orig64.dll (LAZY)", log_txt)
            self.assertNotIn("Universal Proxy initialized.", log_txt)
            self.assertIn("Reclaim pass [0/DllMain] completed:", log_txt)
            self.assertIn("Reclaim pass [1/PostLoader] completed:", log_txt)
            parsed = parse_proxy_log(log_file)
            self.assertEqual(parsed.self_dll, "uplay_r1_loader64.dll")
            self.assertEqual(parsed.steam_appid, "311560")
            self.assertTrue(parsed.healthy, parsed.issues)

            # 2. UTF-8 BOM achievements.json preserved (NOT falsely flagged corrupt!) + Wrote vs AlreadyEarned status
            ach_json = out_gse / "achievements.json"
            ach_json.write_bytes(
                b'\xef\xbb\xbf{\n  "ACRogue_Ach_1": {\n    "earned": true,\n    "earned_time": 111\n  }\n}\n'
            )
            subprocess.check_call(
                [
                    sys.executable,
                    "-c",
                    "import ctypes, sys; d = ctypes.CDLL(sys.argv[1]); "
                    "d.UPLAY_ACH_EarnAchievement.argtypes = [ctypes.c_uint, ctypes.c_void_p]; "
                    "d.UPLAY_ACH_EarnAchievement(2, None); d.UPLAY_ACH_EarnAchievement(2, None)",
                    str(tdir / "uplay_r1_loader64.dll"),
                ]
            )
            data_after_bom = json.loads(ach_json.read_text(encoding="utf-8"))
            self.assertIn("ACRogue_Ach_1", data_after_bom)
            self.assertEqual(data_after_bom["ACRogue_Ach_1"]["earned_time"], 111)
            self.assertIn("ACRogue_Ach_2", data_after_bom)
            self.assertEqual(list(out_gse.glob("achievements.json.corrupt-*")), [])
            log_after_dup = log_file.read_text(encoding="utf-8")
            self.assertIn("Universal Proxy initialized.", log_after_dup)
            self.assertEqual(log_after_dup.count("Wrote Custom JSON ->"), 1)
            self.assertEqual(log_after_dup.count("Custom JSON already unlocked ->"), 1)

            # 3. Corrupt achievements.json moved via MoveFileExW to .corrupt-<ts> and fresh map continues!
            ach_json.write_bytes(b'{"truncated_corrupt": ')
            subprocess.check_call(
                [
                    sys.executable,
                    "-c",
                    "import ctypes, sys; d = ctypes.CDLL(sys.argv[1]); "
                    "d.UPLAY_ACH_EarnAchievement.argtypes = [ctypes.c_uint, ctypes.c_void_p]; "
                    "d.UPLAY_ACH_EarnAchievement(3, None); d.UPLAY_ACH_EarnAchievement(4, None)",
                    str(tdir / "uplay_r1_loader64.dll"),
                ]
            )
            corrupt_files = list(out_gse.glob("achievements.json.corrupt-*"))
            self.assertEqual(len(corrupt_files), 1, "Should quarantine corrupt file once and recover")
            self.assertEqual(corrupt_files[0].read_bytes(), b'{"truncated_corrupt": ')
            recovered = json.loads(ach_json.read_text(encoding="utf-8"))
            self.assertIn("ACRogue_Ach_3", recovered)
            self.assertIn("ACRogue_Ach_4", recovered)

            # 4. Verify R2 early load & deferred reclaim pass logging too
            r2_dir = Path(tmp) / "r2_test"
            r2_dir.mkdir()
            shutil.copy2(r2_proxy, r2_dir / "upc_r2_loader64.dll")
            (r2_dir / "uplay_ach_map.ini").write_text("[Settings]\nSteamAppId = 220240\n", encoding="utf-8")
            subprocess.check_call(
                [
                    sys.executable,
                    "-c",
                    "import ctypes, sys, time; dll = ctypes.WinDLL(sys.argv[1]); time.sleep(0.35)",
                    str(r2_dir / "upc_r2_loader64.dll"),
                ]
            )
            r2_log = (r2_dir / "uplay_ach_debug.log").read_text(encoding="utf-8")
            self.assertIn("DLL loaded: Self=upc_r2_loader64.dll", r2_log)
            self.assertIn("Reclaim pass [1/PostLoader] completed:", r2_log)
            self.assertIn("Reclaim pass [2/Deferred150ms] completed:", r2_log)

    def test_native_proxy_reentrancy_guard_routes_to_orig_without_stack_overflow(self) -> None:
        import json
        import subprocess

        repo_root = Path(__file__).resolve().parent.parent
        r1_proxy = repo_root / "runtime" / "proxy" / "uplay_r1_proxy64.dll"
        tools64 = _find_mingw64_tools()
        if not r1_proxy.is_file() or tools64 is None:
            self._skip_or_fail_native("Requires compiled uplay_r1_proxy64.dll and MSYS2 UCRT64/MinGW64 g++ + dlltool")
        assert tools64 is not None
        gpp_path, dlltool_path = tools64
        gpp = str(gpp_path)
        dlltool = str(dlltool_path)
        env = os.environ.copy()
        env["PATH"] = f"{gpp_path.parent};{env.get('PATH', '')}"

        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp)
            out_gse = bdir / "gse_reentry"
            out_gse.mkdir()

            # 1. Mock uplay_r1_orig64.dll returning 77 from UPLAY_ACH_EarnAchievement
            orig_cpp = bdir / "orig_mock.cpp"
            orig_cpp.write_text(
                'extern "C" __declspec(dllexport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned int, void*) { return 77; }\n',
                encoding="utf-8",
            )
            subprocess.check_call(
                [gpp, "-shared", "-O2", "-static", str(orig_cpp), "-o", str(bdir / "uplay_r1_orig64.dll")],
                env=env,
            )

            # 2. Mock codex.dll that MinHooks UPLAY_ACH_EarnAchievement AND re-enters it recursively!
            detour_cpp = bdir / "detour_reentrant.cpp"
            detour_cpp.write_text(
                r"""
#include <windows.h>
#include <cstdint>
#include <cstring>

typedef int(__cdecl* FnEarn)(unsigned int, void*);
static FnEarn g_exportedEarn = nullptr;

static int __cdecl ReentrantDetourHook(unsigned int id, void* ov) {
    // Re-enter the exported proxy function on the same thread!
    // N1 must catch re-entry and route directly to uplay_r1_orig64.dll (returning 77).
    int inner = g_exportedEarn ? g_exportedEarn(id, ov) : -1;
    return inner + 1000;
}

extern "C" __declspec(dllexport) void __cdecl TouchDetour() {}

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        HMODULE hLoader = GetModuleHandleW(L"uplay_r1_loader64.dll");
        if (hLoader) {
            uint8_t* pTarget = reinterpret_cast<uint8_t*>(GetProcAddress(hLoader, "UPLAY_ACH_EarnAchievement"));
            g_exportedEarn = reinterpret_cast<FnEarn>(pTarget);
            if (pTarget) {
                uintptr_t hint = (reinterpret_cast<uintptr_t>(pTarget) & ~uintptr_t(0xFFFF)) - 0x100000;
                uint8_t* relay = nullptr;
                for (int i = 0; i < 256 && !relay; ++i) {
                    relay = reinterpret_cast<uint8_t*>(
                        VirtualAlloc(reinterpret_cast<LPVOID>(hint - i * 0x10000), 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE)
                    );
                }
                if (relay) {
                    relay[0] = 0xFF; relay[1] = 0x25;
                    uint32_t zero = 0;
                    std::memcpy(relay + 2, &zero, 4);
                    uintptr_t hookAddr = reinterpret_cast<uintptr_t>(&ReentrantDetourHook);
                    std::memcpy(relay + 6, &hookAddr, 8);
                    DWORD oldP = 0;
                    VirtualProtect(pTarget, 8, PAGE_EXECUTE_READWRITE, &oldP);
                    pTarget[0] = 0xE9;
                    int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(relay) - reinterpret_cast<intptr_t>(pTarget + 5));
                    std::memcpy(pTarget + 1, &rel, 4);
                    FlushInstructionCache(GetCurrentProcess(), pTarget, 5);
                    VirtualProtect(pTarget, 8, oldP, &oldP);
                }
            }
        }
    }
    return TRUE;
}
""",
                encoding="utf-8",
            )
            subprocess.check_call(
                [
                    gpp,
                    "-shared",
                    "-O2",
                    "-static",
                    str(detour_cpp),
                    "-o",
                    str(bdir / "codex.dll"),
                    f"-Wl,--out-implib,{bdir / 'libcodex.a'}",
                ],
                env=env,
            )

            # Build minimal def containing ONLY UPLAY_ACH_EarnAchievement so harness doesn't require all 133 forwards on mock orig
            mini_def = bdir / "mini_uplay.def"
            mini_def.write_text("EXPORTS\n    UPLAY_ACH_EarnAchievement\n", encoding="utf-8")
            subprocess.check_call(
                [dlltool, "-d", str(mini_def), "-D", "uplay_r1_loader64.dll", "-l", str(bdir / "libuplay_r1.a")],
                env=env,
            )

            runner_cpp = bdir / "runner.cpp"
            runner_cpp.write_text(
                r"""
#include <windows.h>
#include <cstdio>
extern "C" __declspec(dllimport) void __cdecl TouchDetour();
extern "C" __declspec(dllimport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned int, void*);
int main() {
    TouchDetour();
    for (int i = 0; i < 80; ++i) {
        if (GetFileAttributesW(L"uplay_ach_debug.log") != INVALID_FILE_ATTRIBUTES) {
            Sleep(25);
            break;
        }
        Sleep(25);
    }
    int rc = UPLAY_ACH_EarnAchievement(1, nullptr);
    std::printf("rc=%d\n", rc);
    return (rc == 1077) ? 0 : 3;
}
""",
                encoding="utf-8",
            )
            subprocess.check_call(
                [
                    gpp,
                    "-O2",
                    "-static",
                    str(runner_cpp),
                    "-L",
                    str(bdir),
                    "-lcodex",
                    "-luplay_r1",
                    "-o",
                    str(bdir / "runner.exe"),
                ],
                env=env,
            )

            shutil.copy2(r1_proxy, bdir / "uplay_r1_loader64.dll")
            (bdir / "uplay_ach_map.ini").write_text(
                f"[Settings]\nSteamAppId = 311560\nKeyPrefix = ACRogue_Ach_\n"
                f"WriteGSE = 0\nWriteGoldberg = 0\nCustomJsonDir = {out_gse}\nDebugLog = 1\n",
                encoding="utf-8",
            )

            out = subprocess.check_output([str(bdir / "runner.exe")], cwd=str(bdir), env=env, text=True)
            self.assertEqual(out.strip(), "rc=1077")
            ach_data = json.loads((out_gse / "achievements.json").read_text(encoding="utf-8"))
            self.assertIn("ACRogue_Ach_1", ach_data)
            dbg = (bdir / "uplay_ach_debug.log").read_text(encoding="utf-8")
            self.assertIn("Reclaimed external in-memory detour", dbg)
            # Recorded exactly once despite re-entry!
            self.assertEqual(dbg.count("UPLAY_ACH_EarnAchievement -> RawID=1"), 1)

    def test_sideload32_pe32_exports_deploy_rollback_and_live_x86_iat_hook(self) -> None:
        import json
        import subprocess
        from core.pe_detector import PE_MACHINE_X86, parse_pe
        from tests.test_pe_detector import _build_synthetic_pe

        repo_root = Path(__file__).resolve().parent.parent
        sideload32 = repo_root / "runtime" / "proxy" / "uplay_r1_sideload32.dll"
        if not sideload32.is_file():
            self._skip_or_fail_native("Requires compiled runtime/proxy/uplay_r1_sideload32.dll")

        pe = parse_pe(sideload32)
        self.assertTrue(pe.is_pe)
        self.assertTrue(pe.is_dll)
        self.assertEqual(pe.machine, PE_MACHINE_X86)
        self.assertEqual(pe.arch, "x86")
        expected_17 = {
            "GetFileVersionInfoA",
            "GetFileVersionInfoByHandle",
            "GetFileVersionInfoExA",
            "GetFileVersionInfoExW",
            "GetFileVersionInfoSizeA",
            "GetFileVersionInfoSizeExA",
            "GetFileVersionInfoSizeExW",
            "GetFileVersionInfoSizeW",
            "GetFileVersionInfoW",
            "VerFindFileA",
            "VerFindFileW",
            "VerInstallFileA",
            "VerInstallFileW",
            "VerLanguageNameA",
            "VerLanguageNameW",
            "VerQueryValueA",
            "VerQueryValueW",
        }
        self.assertTrue(expected_17.issubset(set(pe.export_names)))

        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            gdir = troot / "Game32"
            gdir.mkdir()
            (gdir / "Game32.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=False,
                    static_imports={
                        "VERSION.dll": ["GetFileVersionInfoSizeW"],
                        "uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                    },
                )
            )
            ali32 = _build_synthetic_pe(
                arch="x86",
                is_dll=True,
                static_imports={"KERNEL32.dll": ["GetModuleFileNameA"]},
                exports=["THEGFW", "UPLAY_Startup", "UPLAY_ACH_EarnAchievement"],
                section_name=".ALI2130",
            )
            (gdir / "uplay_r1_loader.dll").write_bytes(ali32)
            rep = deploy_r1_proxy(
                game={"name": "Mock x86 ALI213", "slug": "mock32", "steam_appid": "12345", "achievements": {"5": {}}},
                game_dir=gdir,
                backup_root=troot / "bkp",
                manifest_path=troot / "manifest.json",
            )
            self.assertTrue(rep.ok)
            self.assertEqual(rep.deployment_mode, "sideload_version_iat")
            self.assertTrue((gdir / "version.dll").is_file())
            self.assertEqual(rollback_r1_proxy(rep), [])
            self.assertFalse((gdir / "version.dll").exists())
            self.assertEqual((gdir / "uplay_r1_loader.dll").read_bytes(), ali32)

            # Live x86 IAT hook integration harness with MinGW32 g++ (portable across local & CI setup-msys2)
            gpp32 = _find_mingw32_gpp()
            if os.name != "nt" or gpp32 is None:
                self._skip_or_fail_native(
                    "Requires Windows + MinGW32 g++ (i686-w64-mingw32-g++) for live x86 IAT hook harness"
                )
            assert gpp32 is not None
            if True:
                work = troot / "x86_live"
                work.mkdir()
                out_gse = troot / "gse32"
                out_gse.mkdir()

                mock_cpp = work / "mock32.cpp"
                mock_cpp.write_text(
                    r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstring>
static int g_cnt = 0;
extern "C" {
__declspec(dllexport) int __cdecl UPLAY_Startup(unsigned int id, unsigned int, const char*) { return (id == 895) ? 0 : 2; }
__declspec(dllexport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned int id, void*) { if (id == 5) ++g_cnt; return 1; }
__declspec(dllexport) int __cdecl UPLAY_Quit() { return g_cnt; }
}
BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        char p[MAX_PATH] = {0};
        GetModuleFileNameA(hMod, p, MAX_PATH);
        const char* s = strrchr(p, '\\');
        if (_stricmp(s ? s + 1 : p, "uplay_r1_loader.dll") != 0) ExitProcess(99);
    }
    return TRUE;
}
""",
                    encoding="utf-8",
                )
                host_cpp = work / "host32.cpp"
                host_cpp.write_text(
                    r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
extern "C" {
DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR, LPDWORD);
__declspec(dllimport) int __cdecl UPLAY_Startup(unsigned int, unsigned int, const char*);
__declspec(dllimport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned int, void*);
__declspec(dllimport) int __cdecl UPLAY_Quit();
}
int main() {
    DWORD d = 0;
    if (GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\kernel32.dll", &d) == 0) return 10;
    for (int i = 0; i < 80; ++i) {
        if (GetFileAttributesW(L"uplay_ach_debug.log") != INVALID_FILE_ATTRIBUTES) break;
        Sleep(25);
    }
    if (UPLAY_Startup(895, 1, "en-US") != 0) return 11;
    if (UPLAY_ACH_EarnAchievement(5, nullptr) != 1) return 12;
    if (UPLAY_Quit() != 1) return 13;
    return 0;
}
""",
                    encoding="utf-8",
                )
                env32 = os.environ.copy()
                env32["PATH"] = f"{gpp32.parent};{env32.get('PATH', '')}"
                implib32 = work / "libuplay32.a"
                subprocess.check_call(
                    [
                        str(gpp32),
                        "-shared",
                        "-O2",
                        "-static",
                        str(mock_cpp),
                        "-o",
                        str(work / "uplay_r1_loader.dll"),
                        f"-Wl,--out-implib,{implib32}",
                    ],
                    env=env32,
                )
                subprocess.check_call(
                    [
                        str(gpp32),
                        "-O2",
                        "-static",
                        str(host_cpp),
                        str(implib32),
                        "-lversion",
                        "-o",
                        str(work / "Host32.exe"),
                    ],
                    env=env32,
                )
                shutil.copy2(sideload32, work / "version.dll")
                (work / "uplay_ach_map.ini").write_text(
                    f"[Settings]\nSteamAppId = 311560\nKeyPrefix = Test32_Ach_\n"
                    f"WriteGSE = 0\nWriteGoldberg = 0\nCustomJsonDir = {out_gse}\nDebugLog = 1\n",
                    encoding="utf-8",
                )
                res32 = subprocess.run([str(work / "Host32.exe")], cwd=str(work), timeout=10)
                self.assertEqual(res32.returncode, 0)
                ach32 = json.loads((out_gse / "achievements.json").read_text(encoding="utf-8"))
                self.assertTrue(ach32["Test32_Ach_5"]["earned"])

    def test_require_native_tests_env_fails_instead_of_skipping(self) -> None:
        with mock.patch.dict(os.environ, {"REQUIRE_NATIVE_TESTS": "1"}):
            self.assertTrue(_require_native_tests())
            with self.assertRaises(AssertionError):
                self._skip_or_fail_native("missing binary test")
        with mock.patch.dict(os.environ, {"REQUIRE_NATIVE_TESTS": "0"}):
            self.assertFalse(_require_native_tests())
            with self.assertRaises(unittest.SkipTest):
                self._skip_or_fail_native("optional skip test")


if __name__ == "__main__":
    unittest.main()
