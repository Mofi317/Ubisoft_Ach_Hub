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
    monkeypatch.setenv("USERNAME", "johnny")
    raw = (
        "Path1=C:\\Users\\johnny\\Desktop\\Ubisoft_Ach_Hub\n"
        "Path2=C:/Users/johnny/AppData/Roaming/GSE Saves\n"
        'JsonPath="C:\\\\Users\\\\johnny\\\\Documents\\\\save"\n'
        "Email=player.johnny@example.com\n"
        "Fallback=C:\\Tools\\runtime\\codex_fallback\\x64\\uplay_r1_loader64.dll\n"
    )
    scrubbed = scrub_pii(raw)
    assert "johnny" not in scrubbed.lower()
    assert "player.johnny@example.com" not in scrubbed
    assert "codex_fallback" not in scrubbed.lower()
    assert "%USERPROFILE%" in scrubbed
    assert "<REDACTED>" in scrubbed


def test_export_diagnostic_bundle_scrubs_all_members_excludes_saves_and_caps_512kb(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("USERNAME", "johnny")
    game_dir = tmp_path / "Game"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe("x64"))
    # Simulate player save / achievements.json that MUST NEVER appear in ZIP
    (game_dir / "achievements.json").write_text('{"ACRogue_Ach_1": {"earned": true}}', encoding="utf-8")
    (game_dir / "uplay_ach_map.ini").write_text(
        "[Settings]\nSteamAppId = 311560\nCustomJsonDir = C:\\Users\\johnny\\Saves\n",
        encoding="utf-8",
    )
    # 1 MB debug log with PII, email, codex_fallback line, and runtime ID
    dbg_log = game_dir / "uplay_ach_debug.log"
    filler = ("2026-12-15 [INFO] C:/Users/johnny/Game/tick ok | contact=testuser@domain.org\n") * 15000
    tail_marker = (
        "2026-12-15 [INFO] UPLAY_Startup called -> UplayId=9999 | GameVersion=0\n"
        "2026-12-15 [INFO] Fallback=C:\\Users\\johnny\\runtime\\codex_fallback\\x64\\uplay_r1_loader64.dll\n"
    )
    dbg_log.write_text(filler + tail_marker, encoding="utf-8")
    assert dbg_log.stat().st_size > 512 * 1024

    app_log = tmp_path / "ubisoft_ach_hub.log"
    app_log.write_text(
        filler + '2026-12-15 [INFO] "C:\\\\Users\\\\johnny\\\\Hub"\n',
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
            assert "johnny" not in text.lower(), f"Leaked username in {member}"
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
    assert list(gse_dir.glob(".diag_probe_*")) == []


def test_diagnostics_steamid64_computername_manifest_filtering_last_session_and_line_truncation(
    tmp_path: Path, monkeypatch
) -> None:
    import json

    monkeypatch.setenv("USERNAME", "johnny")
    monkeypatch.setenv("COMPUTERNAME", "JOHNNY-RIG01")

    # 1. scrub_pii covers SteamID64 and COMPUTERNAME (without turning JOHNNY-RIG01 into <REDACTED>-RIG01)
    sample = "Host=JOHNNY-RIG01 | SteamUser=76561198012345678 | User=johnny\n"
    scrubbed = scrub_pii(sample)
    assert "<STEAMID64>" in scrubbed
    assert "76561198012345678" not in scrubbed
    assert "<COMPUTERNAME>" in scrubbed
    assert "johnny-rig01" not in scrubbed.lower()
    assert "johnny" not in scrubbed.lower()

    # 2. Selected-game manifest filtering, last-session DB_MISMATCH, and partial leading line drop
    game_a = tmp_path / "GameA"
    game_b = tmp_path / "PrivateOtherGameB"
    game_a.mkdir()
    game_b.mkdir()
    (game_a / "ACC.exe").write_bytes(_make_game_exe("x64"))

    manifest_path = tmp_path / "deployment_manifest.json"
    record_deployment_in_manifest(
        game_dir=game_a,
        exe_dir=game_a,
        game_id="311560",
        mode="light_proxy",
        deployed_files=[game_a / "uplay_r1_map.ini"],
        renamed_originals=[],
        backups=[],
        created_files=[],
        backup_root=tmp_path / "bkp",
        manifest_path=manifest_path,
    )
    record_deployment_in_manifest(
        game_dir=game_b,
        exe_dir=game_b,
        game_id="999999",
        mode="light_proxy",
        deployed_files=[game_b / "secret_other_game.dll"],
        renamed_originals=[],
        backups=[],
        created_files=[],
        backup_root=tmp_path / "bkp",
        manifest_path=manifest_path,
    )

    # Craft uplay_ach_debug.log with an OLD stale session (UplayId=7777) followed by a NEW valid session (UplayId=895)
    (game_a / "uplay_ach_debug.log").write_text(
        "[2026-12-14 01:00:00][x64] DLL loaded: Self=uplay_r1_loader64.dll | Base=0x1000\n"
        "[2026-12-14 01:00:01][x64] UPLAY_Startup called -> UplayId=7777 | GameVersion=1\n"
        "[2026-12-15 02:00:00][x64] DLL loaded: Self=uplay_r1_loader64.dll | Base=0x2000\n"
        "[2026-12-15 02:00:01][x64] UPLAY_Startup called -> UplayId=895 | GameVersion=1\n",
        encoding="utf-8",
    )

    # Craft app_log > 4096 bytes where the exact 4096-byte tail slice lands mid-line inside PARTIAL_FRAGMENT_TOKEN
    tail_body = ("2026-12-15 [INFO] clean complete log line ok\n") * 88  # 88 * 45 = 3960 bytes
    partial_victim = "PREFIX_BEFORE_CUT_" + ("X" * 110) + "_PARTIAL_TAIL_SURVIVOR_LEAK\n"
    full_app_log = ("HEADER_PAD\n" * 30) + partial_victim + tail_body
    cut_offset = len(full_app_log.encode("utf-8")) - 4096
    assert cut_offset > len(("HEADER_PAD\n" * 30).encode("utf-8"))
    app_log = tmp_path / "ubisoft_ach_hub.log"
    app_log.write_text(full_app_log, encoding="utf-8", newline="\n")

    gse_dir = tmp_path / "gse"
    gb_dir = tmp_path / "gb"
    gse_dir.mkdir()
    gb_dir.mkdir()

    out_zip = tmp_path / "filtered_diag.zip"
    export_diagnostic_bundle(
        out_zip,
        game_entry={"slug": "ac_rogue", "name": "AC Rogue", "steam_appid": "311560", "uplay_ids": ["895", "934"]},
        game_dir=game_a,
        app_log_path=app_log,
        manifest_path=manifest_path,
        max_log_bytes=4096,
        gse_saves_root=gse_dir,
        goldberg_saves_root=gb_dir,
    )

    with zipfile.ZipFile(out_zip, "r") as zf:
        # Manifest filtered strictly to GameA (PrivateOtherGameB not exported!)
        man_obj = json.loads(zf.read("rollback_manifest.json").decode("utf-8"))
        assert len(man_obj["games"]) == 1
        assert "privateothergameb" not in json.dumps(man_obj).lower()

        # Partial leading line after byte cut was dropped cleanly
        truncated_app = zf.read("ubisoft_ach_hub.log").decode("utf-8")
        first_two_lines = truncated_app.splitlines()[:2]
        assert first_two_lines == [
            "[TRUNCATED TO LAST 4 KB]",
            "2026-12-15 [INFO] clean complete log line ok",
        ]
        assert "PARTIAL_TAIL_SURVIVOR_LEAK" not in truncated_app

        # DB_MISMATCH scanned only the last session (UplayId=895), ignoring stale UplayId=7777
        summary = zf.read("summary.txt").decode("utf-8")
        assert "DB_MISMATCH" not in summary
