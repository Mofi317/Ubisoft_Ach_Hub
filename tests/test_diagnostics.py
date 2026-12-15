"""Unit tests for PII-scrubbed diagnostic bundle export (core/diagnostics.py)."""

from __future__ import annotations

import zipfile
from pathlib import Path

from core.diagnostics import export_diagnostic_bundle, scrub_pii
from core.proxy_deployer import record_deployment_in_manifest
from tests.test_pe_detector import _build_synthetic_pe


def _make_game_exe(arch: str = "x64") -> bytes:
    loader = "uplay_r1_loader64.dll" if arch == "x64" else "uplay_r1_loader.dll"
    return _build_synthetic_pe(
        arch=arch,
        is_dll=False,
        static_imports={
            "KERNEL32.dll": ["ExitProcess"],
            "VERSION.dll": ["GetFileVersionInfoSizeA"],
            loader: ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
        },
    )


def test_scrub_pii_masks_all_windows_path_variants_emails_and_codex_fallback(monkeypatch) -> None:
    monkeypatch.setenv("USERNAME", "mahamd")
    raw = (
        "Path1=C:\\Users\\mahamd\\Desktop\\Ubisoft_Ach_Hub\n"
        "Path2=C:/Users/mahamd/AppData/Roaming/GSE Saves\n"
        'JsonPath="C:\\\\Users\\\\mahamd\\\\Documents\\\\save"\n'
        "Email=player.mahamd@example.com\n"
        "Fallback=C:\\Tools\\runtime\\codex_fallback\\x64\\uplay_r1_loader64.dll\n"
    )
    scrubbed = scrub_pii(raw)
    assert "mahamd" not in scrubbed.lower()
    assert "player.mahamd@example.com" not in scrubbed
    assert "codex_fallback" not in scrubbed.lower()
    assert "%USERPROFILE%" in scrubbed
    assert "<REDACTED>" in scrubbed


def test_export_diagnostic_bundle_scrubs_all_members_excludes_saves_and_caps_512kb(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("USERNAME", "mahamd")
    game_dir = tmp_path / "Game"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe("x64"))
    # Simulate player save / achievements.json that MUST NEVER appear in ZIP
    (game_dir / "achievements.json").write_text('{"ACRogue_Ach_1": {"earned": true}}', encoding="utf-8")
    (game_dir / "uplay_ach_map.ini").write_text(
        "[Settings]\nSteamAppId = 311560\nCustomJsonDir = C:\\Users\\mahamd\\Saves\n",
        encoding="utf-8",
    )
    # 1 MB debug log with PII, email, codex_fallback line, and runtime ID
    dbg_log = game_dir / "uplay_ach_debug.log"
    filler = ("2026-12-15 [INFO] C:/Users/mahamd/Game/tick ok | contact=testuser@domain.org\n") * 15000
    tail_marker = (
        "2026-12-15 [INFO] UPLAY_Startup called -> UplayId=9999 | GameVersion=0\n"
        "2026-12-15 [INFO] Fallback=C:\\Users\\mahamd\\runtime\\codex_fallback\\x64\\uplay_r1_loader64.dll\n"
    )
    dbg_log.write_text(filler + tail_marker, encoding="utf-8")
    assert dbg_log.stat().st_size > 512 * 1024

    app_log = tmp_path / "ubisoft_ach_hub.log"
    app_log.write_text(
        filler + '2026-12-15 [INFO] "C:\\\\Users\\\\mahamd\\\\Hub"\n',
        encoding="utf-8",
    )

    manifest_path = tmp_path / "deployment_manifest.json"
    record_deployment_in_manifest(
        game_dir=game_dir,
        exe_dir=game_dir,
        game_id="311560",
        mode="sideload_version_iat",
        deployed_files=[game_dir / "version.dll"],
        renamed_originals=[],
        backups=[],
        created_files=[game_dir / "version.dll"],
        backup_root=tmp_path / "bkp",
        manifest_path=manifest_path,
    )

    gse_dir = tmp_path / "gse"
    gb_dir = tmp_path / "gb"
    gse_dir.mkdir()
    gb_dir.mkdir()

    out_zip = tmp_path / "diag.zip"
    game_entry = {"slug": "ac_rogue", "name": "Assassin's Creed Rogue", "steam_appid": "311560", "uplay_ids": ["895", "934"]}
    export_diagnostic_bundle(
        out_zip,
        game_entry=game_entry,
        game_dir=game_dir,
        build_mode="public",
        app_log_path=app_log,
        manifest_path=manifest_path,
        max_log_bytes=512 * 1024,
        gse_saves_root=gse_dir,
        goldberg_saves_root=gb_dir,
    )

    assert out_zip.is_file()
    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())
        assert names == {
            "summary.txt",
            "ubisoft_ach_hub.log",
            "uplay_ach_debug.log",
            "uplay_ach_map.ini",
            "rollback_manifest.json",
        }
        assert "achievements.json" not in names

        for member in names:
            raw_bytes = zf.read(member)
            text = raw_bytes.decode("utf-8")
            assert "mahamd" not in text.lower(), f"Leaked username in {member}"
            assert "testuser@domain.org" not in text, f"Leaked email in {member}"
            assert "codex_fallback" not in text.lower(), f"Leaked codex_fallback in {member}"
            if member in ("ubisoft_ach_hub.log", "uplay_ach_debug.log"):
                assert text.startswith("[TRUNCATED TO LAST 512 KB]\n")
                assert len(raw_bytes) <= (512 * 1024) + 64

        summary = zf.read("summary.txt").decode("utf-8")
        assert "DB_MISMATCH" in summary
        assert "9999" in summary
        assert "AV_QUARANTINE_SUSPECT" in summary


def test_export_diagnostic_bundle_detects_r2_product_id_mismatch_and_foreign_version(tmp_path: Path) -> None:
    game_dir = tmp_path / "ScottPilgrim"
    game_dir.mkdir()
    (game_dir / "Scott.exe").write_bytes(_make_game_exe("x64"))
    (game_dir / "version.dll").write_bytes(b"FOREIGN_ASI_LOADER")
    (game_dir / "uplay_ach_debug.log").write_text(
        "[2026-12-15 03:30:00][R2-x64] UPC_Init called -> Version=1 | ProductId=8888\n",
        encoding="utf-8",
    )

    gse_dir = tmp_path / "gse"
    gb_dir = tmp_path / "gb"
    gse_dir.mkdir()
    gb_dir.mkdir()

    out_zip = tmp_path / "r2_diag.zip"
    export_diagnostic_bundle(
        out_zip,
        game_entry={"slug": "scott", "name": "Scott Pilgrim", "steam_appid": "2215260", "uplay_ids": ["5705"]},
        game_dir=game_dir,
        manifest_path=tmp_path / "nonexistent_manifest.json",
        gse_saves_root=gse_dir,
        goldberg_saves_root=gb_dir,
    )

    with zipfile.ZipFile(out_zip, "r") as zf:
        summary = zf.read("summary.txt").decode("utf-8")
        assert "DB_MISMATCH" in summary
        assert "8888" in summary
        assert "FOREIGN_VERSION_DLL" in summary
        assert "rollback_manifest.json" not in set(zf.namelist())
