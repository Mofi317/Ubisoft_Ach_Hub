"""Unit & regression tests for v1.0.1 data-safety, atomic I/O, and GUI/Tray hardening."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

import main as app_main
from core.atomic_io import atomic_write_json, replace_with_retry
from core.config import ConfigManager, HubConfig
from core.file_deployer import FileDeployer, compute_sha256
from core.gse_writer import CorruptAchievementsError, GSESavesWriter
from core.runtime_paths import get_writable_data_dir
from core.tray_service import TrayAutoWatchService


class TestV101Hardening(unittest.TestCase):
    # --- 1. GSE Saves achievements.json corruption protection ---

    def test_gse_writer_truncated_json_quarantines_and_never_wipes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer = GSESavesWriter(gse_saves_root=root)
            target = writer.target_path_for("298110")
            target.parent.mkdir(parents=True, exist_ok=True)
            truncated = '{"FarCry4_Ach_1": {"earned": true, "earned_time": 170000'
            target.write_text(truncated, encoding="utf-8")

            with self.assertRaises(CorruptAchievementsError) as ctx:
                writer.record_unlock("298110", "FarCry4_Ach_2", earned_time=1700000100)

            self.assertIsNotNone(ctx.exception.backup_path)
            assert ctx.exception.backup_path is not None
            self.assertTrue(ctx.exception.backup_path.is_file())
            self.assertIn(".corrupt-", ctx.exception.backup_path.name)
            self.assertEqual(ctx.exception.backup_path.read_text(encoding="utf-8"), truncated)
            # Original file must NOT have been wiped or overwritten with {}
            self.assertEqual(target.read_text(encoding="utf-8"), truncated)

    def test_gse_writer_invalid_utf8_quarantines_and_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer = GSESavesWriter(gse_saves_root=root)
            target = writer.target_path_for("242050")
            target.parent.mkdir(parents=True, exist_ok=True)
            bad_bytes = b"\xff\xfe\x80\x81invalid-utf8"
            target.write_bytes(bad_bytes)

            with self.assertRaises(CorruptAchievementsError) as ctx:
                writer.record_unlock("242050", "ACBF_Ach_1", earned_time=1700000200)

            assert ctx.exception.backup_path is not None
            self.assertTrue(ctx.exception.backup_path.is_file())
            self.assertEqual(ctx.exception.backup_path.read_bytes(), bad_bytes)
            self.assertEqual(target.read_bytes(), bad_bytes)

    # --- 2. ConfigManager & FileDeployer JSON corruption quarantine ---

    def test_config_manager_quarantines_corrupt_json_and_logs_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "hub_config.json"
            corrupt_text = '{"steam_api_key": "SECRET", broken_json'
            cfg_path.write_text(corrupt_text, encoding="utf-8")

            mgr = ConfigManager(cfg_path)
            with self.assertLogs("ubisoft_ach_hub", level=logging.WARNING) as logs:
                cfg = mgr.load()

            self.assertIsInstance(cfg, HubConfig)
            self.assertTrue(any("Corrupt hub_config.json" in m for m in logs.output))
            quarantined = list(Path(tmp).glob("hub_config.json.corrupt-*"))
            self.assertEqual(len(quarantined), 1)
            self.assertEqual(quarantined[0].read_text(encoding="utf-8"), corrupt_text)

            # Saving fresh defaults preserves the quarantined corrupt copy untouched
            mgr.save(cfg)
            self.assertTrue(cfg_path.is_file())
            self.assertTrue(quarantined[0].is_file())
            self.assertEqual(quarantined[0].read_text(encoding="utf-8"), corrupt_text)

    def test_file_deployer_quarantines_corrupt_manifest_batches_and_ops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            broot = Path(tmp) / "backups"
            broot.mkdir()
            (broot / "manifest.json").write_text("{broken manifest", encoding="utf-8")
            (broot / "batch_deployments.json").write_text("[{broken batch", encoding="utf-8")
            (broot / "operation_log.json").write_text("not json at all", encoding="utf-8")

            emitted = []
            deployer = FileDeployer(backup_root=broot, on_log=emitted.append)
            with self.assertLogs("ubisoft_ach_hub", level=logging.WARNING):
                self.assertEqual(deployer.list_backups(), [])
                self.assertEqual(deployer.list_folder_deployments(), [])
                self.assertEqual(deployer.list_operations(), [])

            self.assertEqual(len(list(broot.glob("manifest.json.corrupt-*"))), 1)
            self.assertEqual(len(list(broot.glob("batch_deployments.json.corrupt-*"))), 1)
            self.assertEqual(len(list(broot.glob("operation_log.json.corrupt-*"))), 1)
            self.assertGreaterEqual(len(emitted), 3)

    # --- 3. Write-Ahead Journal + Auto-Restore on SHA-256 Mismatch ---

    def test_deploy_folder_write_ahead_journal_and_rollback_after_mid_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            dst = root / "dst"
            (src / "sub").mkdir(parents=True)
            dst.mkdir(parents=True)

            # Pre-existing file that will be replaced by a_existing.txt
            (dst / "a_existing.txt").write_text("ORIGINAL_CONTENT", encoding="utf-8")
            (src / "a_existing.txt").write_text("NEW_CONTENT_1", encoding="utf-8")
            (src / "sub" / "b_added.txt").write_text("NEW_CONTENT_2", encoding="utf-8")
            (src / "sub" / "c_crash.txt").write_text("NEW_CONTENT_3", encoding="utf-8")

            deployer = FileDeployer(backup_root=root / "backups")
            real_deploy_file = deployer.deploy_file
            seen_in_progress = []

            def _flaky_deploy_file(*args, **kwargs):
                # Verify journal ALREADY exists on disk with status="in_progress" before copying
                raw = json.loads(deployer.batches_path.read_text(encoding="utf-8"))
                seen_in_progress.append(raw[-1]["status"])
                source_arg = Path(kwargs.get("source_path") or args[0])
                if source_arg.name == "c_crash.txt":
                    raise RuntimeError("Simulated mid-batch I/O failure")
                return real_deploy_file(*args, **kwargs)

            with mock.patch.object(deployer, "deploy_file", side_effect=_flaky_deploy_file):
                with self.assertRaises(RuntimeError):
                    deployer.deploy_folder(src, dst, create_backup=True, confirmed=True)

            self.assertTrue(seen_in_progress and all(s == "in_progress" for s in seen_in_progress))

            # Batch record must be persisted with status='partial' and full rollback metadata
            batches = deployer.list_folder_deployments(include_restored=False)
            self.assertEqual(len(batches), 1)
            rec = batches[0]
            self.assertEqual(rec.status, "partial")
            self.assertEqual(len(rec.replaced_files), 1)
            self.assertEqual(len(rec.created_files), 1)

            # Rollback must restore a_existing.txt, delete b_added.txt, and clean empty sub/
            report = deployer.restore_folder_deployment(rec.batch_id, confirmed=True)
            self.assertEqual(report.status, "completed")
            self.assertEqual((dst / "a_existing.txt").read_text(encoding="utf-8"), "ORIGINAL_CONTENT")
            self.assertFalse((dst / "sub" / "b_added.txt").exists())
            self.assertFalse((dst / "sub").exists())

    def test_deploy_file_auto_restores_backup_on_post_write_sha256_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "new.dll"
            dst = root / "game" / "target.dll"
            dst.parent.mkdir(parents=True)

            src.write_bytes(b"NEW_PAYLOAD_DATA")
            dst.write_bytes(b"ORIGINAL_GOOD_DLL")
            orig_hash = compute_sha256(dst)

            deployer = FileDeployer(backup_root=root / "backups")
            real_sha = compute_sha256
            call_count = {"dst": 0}

            def _tampered_sha(path: Path, *args, **kwargs) -> str:
                p = Path(path)
                if p.resolve() == dst.resolve():
                    call_count["dst"] += 1
                    # 1st call: pre-existing dst hash; 2nd call: backup_file hash; 3rd call: post-write verify
                    if call_count["dst"] == 3:
                        return "0" * 64
                return real_sha(p, *args, **kwargs)

            with mock.patch("core.file_deployer.compute_sha256", side_effect=_tampered_sha):
                with self.assertRaises(IOError) as ctx:
                    deployer.deploy_file(src, dst, mode="copy", create_backup=True, verify_hash=True, confirmed=True)

            self.assertIn("Post-write SHA-256 mismatch", str(ctx.exception))
            self.assertIn("Automatically restored backup", str(ctx.exception))
            # Destination must be automatically restored to original bytes!
            self.assertEqual(dst.read_bytes(), b"ORIGINAL_GOOD_DLL")
            self.assertEqual(compute_sha256(dst), orig_hash)

    # --- 4. Centralized Atomic Write fsync + PermissionError Retry ---

    def test_atomic_write_calls_fsync_and_retries_on_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "state.json"
            real_replace = os.replace
            real_fsync = os.fsync
            attempts = {"replace": 0, "fsync": 0}

            def _flaky_replace(src, dst):
                attempts["replace"] += 1
                if attempts["replace"] <= 2:
                    raise PermissionError(13, "File locked by antivirus / watcher")
                return real_replace(src, dst)

            def _spy_fsync(fd):
                attempts["fsync"] += 1
                return real_fsync(fd)

            with mock.patch("core.atomic_io.os.replace", side_effect=_flaky_replace), \
                 mock.patch("core.atomic_io.os.fsync", side_effect=_spy_fsync), \
                 mock.patch("core.atomic_io.time.sleep") as mock_sleep:
                atomic_write_json(target, {"ok": True}, max_attempts=5, base_delay=0.01)

            self.assertEqual(attempts["fsync"], 1)
            self.assertEqual(attempts["replace"], 3)
            self.assertEqual(mock_sleep.call_count, 2)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"ok": True})
            # Ensure no leftover temp files remain
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["state.json"])

    def test_replace_with_retry_raises_after_exhausting_attempts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "a.tmp"
            dst = Path(tmp) / "a.json"
            src.write_text("x", encoding="utf-8")
            with mock.patch("core.atomic_io.os.replace", side_effect=PermissionError("locked")), \
                 mock.patch("core.atomic_io.time.sleep") as mock_sleep:
                with self.assertRaises(PermissionError):
                    replace_with_retry(src, dst, max_attempts=3, base_delay=0.01)
            self.assertEqual(mock_sleep.call_count, 2)

    # --- 5. Writable-dir fallback & games_db.json recovery ---

    def test_get_writable_data_dir_fallback_and_portable_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            app_dir = root / "ProgramFilesApp"
            app_dir.mkdir()
            fake_local = root / "LocalAppData"

            with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(fake_local)}):
                # 1. Writable folder -> stays portable beside app_dir
                self.assertEqual(get_writable_data_dir(app_dir), app_dir)

                # 2. Protected/read-only folder -> falls back to %LOCALAPPDATA%\Ubisoft_Ach_Hub
                with mock.patch("core.runtime_paths.is_dir_writable", return_value=False):
                    resolved = get_writable_data_dir(app_dir)
                    self.assertEqual(resolved, fake_local / "Ubisoft_Ach_Hub")
                    self.assertTrue(resolved.is_dir())

                # 3. Explicit portable.flag overrides fallback
                (app_dir / "portable.flag").write_text("", encoding="utf-8")
                with mock.patch("core.runtime_paths.is_dir_writable", return_value=False):
                    self.assertEqual(get_writable_data_dir(app_dir), app_dir)

    def test_load_games_db_recovers_missing_and_corrupt_from_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_db = root / "bundle" / "games_db.json"
            bundle_db.parent.mkdir()
            valid_payload = {"games": [{"slug": "fc4", "name": "Far Cry 4"}]}
            bundle_db.write_text(json.dumps(valid_payload), encoding="utf-8")

            # Missing target recovers from bundle
            missing_target = root / "user" / "games_db.json"
            loaded = app_main.load_games_db(missing_target, fallback_candidates=(bundle_db,))
            self.assertEqual(loaded, valid_payload)
            self.assertTrue(missing_target.is_file())

            # Corrupt target is quarantined and recovered from bundle
            missing_target.write_text("{corrupt games db", encoding="utf-8")
            recovered = app_main.load_games_db(missing_target, fallback_candidates=(bundle_db,))
            self.assertEqual(recovered, valid_payload)
            self.assertEqual(len(list(missing_target.parent.glob("games_db.json.corrupt-*"))), 1)
            self.assertEqual(json.loads(missing_target.read_text(encoding="utf-8")), valid_payload)

    # --- 6. GUI SchemaFetcherModal exc capture & Tray withdraw safety ---

    def test_schema_fetcher_modal_fetch_steam_error_no_nameerror_regression(self) -> None:
        scheduled = []
        done_ev = threading.Event()

        class _DummyVar:
            def __init__(self, val: str = "") -> None:
                self.val = val

            def get(self) -> str:
                return self.val

            def set(self, val: str) -> None:
                self.val = val

        class _DummyWin:
            def after(self, _delay: int, cb) -> None:
                scheduled.append(cb)
                done_ev.set()

        modal = object.__new__(app_main.SchemaFetcherModal)
        modal.steam_id_var = _DummyVar("298110")
        modal.status_var = _DummyVar("")
        modal.win = _DummyWin()
        modal.app = types.SimpleNamespace(config=HubConfig(steam_api_key=""))

        with mock.patch("main.fetch_from_steam", side_effect=RuntimeError("Steam HTTP 503")), \
             mock.patch("main.messagebox.showerror") as mock_err:
            modal._fetch_steam()
            self.assertTrue(done_ev.wait(timeout=3.0), "Worker thread did not schedule UI callback")
            # Execute the scheduled lambda AFTER the worker thread has exited the `except` block
            self.assertEqual(len(scheduled), 1)
            scheduled[0]()

        self.assertEqual(modal.status_var.get(), "Steam fetch failed: Steam HTTP 503")
        mock_err.assert_called_once()
        self.assertIn("Steam HTTP 503", mock_err.call_args[0][1])

    def test_window_close_only_hides_when_tray_icon_is_actually_active(self) -> None:
        svc = TrayAutoWatchService(
            get_registered_games=lambda: [],
            on_game_launched=lambda _p: None,
            on_game_exited=lambda _p: None,
            enable_tray_icon=False,
            poll_interval=60.0,
        )
        try:
            svc.set_enabled(True)
            self.assertTrue(svc.is_enabled)
            self.assertFalse(svc.has_active_tray_icon)

            gui = object.__new__(app_main.UbisoftAchHubGUI)
            gui._quitting = False
            gui.tray_service = svc
            gui.root = mock.MagicMock()
            gui._log_threadsafe = mock.MagicMock()
            gui._quit_application = mock.MagicMock()

            # Tray is enabled, but _tray_icon is None -> MUST quit instead of withdrawing!
            gui._on_window_close_request()
            gui.root.withdraw.assert_not_called()
            gui._quit_application.assert_called_once()

            # Now simulate an active tray icon -> MUST withdraw instead of quitting!
            gui._quit_application.reset_mock()
            svc._tray_icon = object()
            self.assertTrue(svc.has_active_tray_icon)
            gui._on_window_close_request()
            gui.root.withdraw.assert_called_once()
            gui._quit_application.assert_not_called()
        finally:
            svc._tray_icon = None
            svc.shutdown()


if __name__ == "__main__":
    unittest.main()
