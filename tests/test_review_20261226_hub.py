"""Bugs in the window and its helpers, found in the review of 2026-12-26. Each test failed before its fix."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Tuple
from unittest import mock

import pytest

import main as app_main
from core import save_vault
from core.config import ConfigManager, HubConfig, RegisteredGameProfile
from core.diagnostics import scrub_pii
from core.file_deployer import FileDeployer
from core.gse_writer import GSESavesWriter
from core.ini_manager import IniManager
from core.save_vault import SaveVault, detect_save_folders
from tools.check_package import differences, package_hashes

GAME: Dict[str, Any] = {"slug": "game_one", "name": "Game One", "steam_appid": "111", "uplay_ids": ["46"], "exe": "one.exe"}


class _Var:
    def __init__(self, value: Any = "") -> None:
        self.value = value

    def get(self, *_index: Any) -> Any:
        return self.value

    def set(self, value: Any) -> None:
        self.value = value


class _Box:
    """A text box: Tk adds one line break at the end."""

    def __init__(self) -> None:
        self.text = ""

    def get(self, *_index: Any) -> str:
        return self.text + "\n"

    def delete(self, *_index: Any) -> None:
        self.text = ""

    def insert(self, _index: str, text: str) -> None:
        self.text += text


@pytest.fixture
def dialogs(monkeypatch: pytest.MonkeyPatch) -> List[Tuple[str, str, str]]:
    seen: List[Tuple[str, str, str]] = []
    for kind in ("showinfo", "showwarning", "showerror", "askyesno"):
        monkeypatch.setattr(
            app_main.messagebox, kind, lambda title, text="", _kind=kind, **_k: seen.append((_kind, title, text)) or True
        )
    return seen


@pytest.fixture
def app(tmp_path: Path) -> Any:
    hub = app_main.UbisoftAchHubGUI.__new__(app_main.UbisoftAchHubGUI)
    hub.games = [GAME]
    hub._current_game = lambda: GAME
    hub._log_threadsafe = lambda _msg: None
    hub.file_deployer = FileDeployer(backup_root=tmp_path / "backups")
    hub.dll_manager = SimpleNamespace(deployer=FileDeployer(backup_root=tmp_path / "dll_backups"))
    hub.ini_manager = IniManager()
    hub.save_vault = SaveVault(tmp_path / "vault")
    hub._refresh_snapshots_list = mock.Mock()
    hub.snapshot_note_var = _Var()
    hub.editor_box, hub.editor_status_label = _Box(), SimpleNamespace(configure=lambda **_k: None)
    hub.editor_file_var, hub.editor_mode_var = _Var(), _Var("ini")
    return hub


# --- Save vault ---


def test_the_shared_folder_of_all_games_is_never_filled_in(tmp_path: Path) -> None:
    shared = tmp_path / "uplay" / "CODEX" / "Saves"
    own = tmp_path / "R1 UplayEmu Saves" / "46"
    for folder in (shared / "two", own):
        folder.mkdir(parents=True)
    found = [d for d in detect_save_folders(GAME, appdata_root=tmp_path) if d.exists]
    assert found[0].path == own
    assert {d.path for d in found if d.shared} == {shared, tmp_path / "uplay"}


def test_a_snapshot_of_the_shared_folder_asks_first(app: Any, dialogs: Any, tmp_path: Path, monkeypatch: Any) -> None:
    shared = tmp_path / "uplay" / "CODEX" / "Saves"
    shared.mkdir(parents=True)
    (shared / "two.save").write_text("two", encoding="utf-8")
    app._shared_save_paths, app.save_folder_var = [shared], _Var(str(shared).replace("\\", "/"))
    monkeypatch.setattr(app_main.messagebox, "askyesno", lambda *_a, **_k: False)
    app._create_snapshot()
    assert app.save_vault.list_snapshots() == []


@pytest.mark.parametrize("had_files", [True, False])
def test_a_restore_that_is_stopped_puts_the_saves_back(tmp_path: Path, monkeypatch: Any, had_files: bool) -> None:
    saves, vault = tmp_path / "saves", SaveVault(tmp_path / "vault")
    saves.mkdir()
    for name in "abc":
        (saves / f"{name}.save").write_text(f"{name}-old", encoding="utf-8")
    snapshot = vault.create_snapshot("game_one", saves)
    for name in "abc":
        (saves / f"{name}.save").write_text(f"{name}-new", encoding="utf-8")
    if not had_files:
        (saves / "a.save").unlink()
    before = {p.name: p.read_text(encoding="utf-8") for p in saves.iterdir()}

    real_copy = save_vault.atomic_copy_file

    def _copy(source: Path, dest: Path, **kwargs: Any) -> Path:
        if Path(dest) == (saves / "c.save").resolve():
            raise PermissionError(13, "in use")
        return real_copy(source, dest, **kwargs)

    monkeypatch.setattr(save_vault, "atomic_copy_file", _copy)
    with pytest.raises(OSError, match="as they were before"):
        vault.restore_snapshot(snapshot)
    assert {p.name: p.read_text(encoding="utf-8") for p in saves.iterdir()} == before


def test_a_stopped_restore_without_a_safety_copy_deletes_nothing(tmp_path: Path, monkeypatch: Any) -> None:
    saves, vault = tmp_path / "saves", SaveVault(tmp_path / "vault")
    saves.mkdir()
    for name in "ab":
        (saves / f"{name}.save").write_text(name, encoding="utf-8")
    snapshot = vault.create_snapshot("game_one", saves)
    real_copy = save_vault.atomic_copy_file

    def _copy(source: Path, dest: Path, **kwargs: Any) -> Path:
        if Path(dest).name == "b.save":
            raise PermissionError(13, "in use")
        return real_copy(source, dest, **kwargs)

    monkeypatch.setattr(save_vault, "atomic_copy_file", _copy)
    with pytest.raises(OSError, match="could not be put back: a.save"):
        vault.restore_snapshot(snapshot, create_safety_backup=False)
    assert sorted(p.name for p in saves.iterdir()) == ["a.save", "b.save"]


def test_an_empty_folder_gives_no_snapshot(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    vault = SaveVault(tmp_path / "vault")
    with pytest.raises(ValueError, match="no save files"):
        vault.create_snapshot("game_one", tmp_path / "empty")
    assert vault.list_snapshots() == []


# --- Restore Last Backup and the editors ---


def test_restore_last_backup_keeps_what_was_there(app: Any, dialogs: Any, tmp_path: Path) -> None:
    writer = GSESavesWriter(gse_saves_root=tmp_path / "gse")
    writer.record_unlock("111", "ONE")
    target = writer.target_path_for("111")
    app.file_deployer.backup_file(target, operation="gse_editor")
    writer.record_unlock("111", "TWO")
    app._restore_last_deploy_backup()
    assert set(writer.read_achievements("111")) == {"ONE"}
    app._restore_last_deploy_backup()  # what the question promises: a second click brings it back
    assert set(writer.read_achievements("111")) == {"ONE", "TWO"}


def test_the_ini_editor_keeps_every_version(app: Any, dialogs: Any, tmp_path: Path) -> None:
    ini = tmp_path / "upc_r2.ini"
    ini.write_text("[Settings]\nTicket = REAL\n", encoding="utf-8")
    app.editor_file_var.set(str(ini))
    app._load_ini_into_editor()
    for ticket in ("try1", "try2"):
        app.editor_box.text = f"[Settings]\nTicket = {ticket}\n"
        app._save_editor_content()
    assert ini.read_text(encoding="utf-8") == "[Settings]\nTicket = try2\n"
    kept = [Path(b.backup_path).read_text(encoding="utf-8") for b in app.file_deployer.list_backups()]
    assert [text.split("= ")[1].strip() for text in kept] == ["REAL", "try1"]


@pytest.mark.parametrize("load_first", [True, False])
def test_the_ini_editor_does_not_overwrite_what_it_has_not_loaded(
    app: Any, dialogs: Any, tmp_path: Path, load_first: bool
) -> None:
    ini = tmp_path / "ach_core.ini"
    ini.write_text("[Settings]\nSteamAppId = 111\n", encoding="utf-8")
    app.editor_file_var.set(str(ini))
    if load_first:
        app._load_ini_into_editor()
        ini.write_text("[Settings]\nSteamAppId = 222\n", encoding="utf-8")
    now = ini.read_bytes()
    app._save_editor_content()
    assert ini.read_bytes() == now
    assert dialogs[-1][0] == "showerror"


def test_the_json_editor_says_that_a_dry_run_saved_nothing(app: Any, dialogs: Any, tmp_path: Path) -> None:
    GSESavesWriter(gse_saves_root=tmp_path / "gse").record_unlock("111", "ONE")
    app._build_writer = lambda: GSESavesWriter(gse_saves_root=tmp_path / "gse", dry_run=True)
    app._load_gse_json_into_editor()
    app.editor_box.text = "{}"
    app._save_editor_content()
    assert "nothing was changed" in dialogs[-1][2]
    assert app.file_deployer.list_backups() == []


# --- Deploy, settings, selected game ---


@pytest.mark.parametrize("folder", [True, False])
def test_a_failed_copy_is_not_reported_as_complete(
    app: Any, dialogs: Any, tmp_path: Path, monkeypatch: Any, folder: bool
) -> None:
    source, dest = tmp_path / "src", tmp_path / "game"
    source.mkdir()
    dest.mkdir()
    (source / "b.cfg").write_text("new", encoding="utf-8")
    app.deploy_src_var, app.deploy_dest_var, app.game_dir_var = _Var(str(source if folder else source / "b.cfg")), _Var(str(dest)), _Var()
    monkeypatch.setattr("core.file_deployer._atomic_copy_file", mock.Mock(side_effect=PermissionError(13, "in use")))
    app._deploy_file_action(dry_run=False)
    assert dialogs[-1][0] in ("showerror", "showwarning")
    assert not any("Complete" in title and "Not" not in title for _kind, title, _text in dialogs)


def test_settings_that_could_not_be_read_are_not_replaced(tmp_path: Path, monkeypatch: Any) -> None:
    path = tmp_path / "hub_config.json"
    def game(key: str) -> RegisteredGameProfile:
        return RegisteredGameProfile(game_key=key, game_name=key, exe_name=f"{key}.exe", game_dir="", adapter_name="")

    ConfigManager(path).save(HubConfig(steam_api_key="KEY", registered_games=[game("game_one")]))
    saved = path.read_bytes()

    manager = ConfigManager(path)
    with monkeypatch.context() as locked:
        locked.setattr("core.config.read_text_with_retry", mock.Mock(side_effect=PermissionError(13, "in use")))
        config = manager.load()
    config.mirror_goldberg = True
    with pytest.raises(OSError, match="start it again"):
        manager.save(config)
    assert path.read_bytes() == saved
    # This reads the file again before it writes, so it may go on.
    assert [g.game_key for g in manager.register_game(game("two")).registered_games] == ["game_one", "two"]
    assert ConfigManager(path).load().steam_api_key == "KEY"


def test_the_log_of_the_previous_game_is_not_used_for_the_next_one(app: Any) -> None:
    for name in ("_sync_reg_uplay_id_for_current_game", "_refresh_game_summary", "_refresh_detected_save_folders", "_refresh_quick_play_status"):
        setattr(app, name, lambda: None)
    app.log_override_var = _Var("one/upc_r1.log")
    app._shown_slug = "game_one"
    app._on_game_changed()
    assert app.log_override_var.get()
    app._current_game = lambda: {"slug": "game_two"}
    app._on_game_changed()
    assert app.log_override_var.get() == ""


def test_target_fields_follow_the_game_folder_unless_the_user_chose_them(app: Any, monkeypatch: Any) -> None:
    app._scan_game_dir = lambda: None
    app.game_dir_var, app.schema_target_dir_var, app.deploy_dest_var = _Var("C:/A"), _Var("C:/A"), _Var("D:/mine")
    monkeypatch.setattr(app_main.filedialog, "askdirectory", lambda **_k: "C:/B")
    app._browse_game_dir()
    assert (app.schema_target_dir_var.get(), app.deploy_dest_var.get()) == ("C:/B", "D:/mine")


# --- Bug report and package ---


@pytest.mark.parametrize("text", [
    r"D:\johnny_games\hub\hub.exe", r"D:\Games\johnny2\game.exe", r"\\NAS\johnny_share\x", r"C:\Users\Johnny Miller\Desktop\x",
])
def test_the_bug_report_hides_the_user_name_inside_other_names(monkeypatch: Any, text: str) -> None:
    monkeypatch.setenv("USERNAME", "johnny")
    monkeypatch.setenv("USERPROFILE", r"C:\Users\johnny")
    scrubbed = scrub_pii(text)
    assert "johnny" not in scrubbed.lower()
    assert "miller" not in scrubbed.lower()


def test_ordinary_words_that_contain_the_user_name_stay(monkeypatch: Any) -> None:
    monkeypatch.setenv("USERNAME", "mark")
    monkeypatch.setenv("USERPROFILE", r"C:\Users\mark")
    assert scrub_pii("bookmarks marker C:\\Users\\mark\\x") == "bookmarks marker %USERPROFILE%\\x"


def test_the_package_check_sees_every_program_file_in_runtime(tmp_path: Path) -> None:
    package = tmp_path / "p.zip"
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("Hub/_internal/python3.dll", b"python")
        zf.writestr("Hub/runtime/proxy/ach_core32.dll", b"tested")
        zf.writestr("Hub/runtime/loaders/r1_x64/uplay_r1_loader64.dll", b"Ubisoft")
        zf.writestr("Hub/runtime/lumaplay/x64/LumaPlay_x64.exe", b"LumaPlay")
    problems = differences(package_hashes(package), {"ach_core32.dll": hashlib.sha256(b"tested").hexdigest()})
    assert problems == [
        "loaders/r1_x64/uplay_r1_loader64.dll: not listed in BUILDING.md",
        "lumaplay/x64/LumaPlay_x64.exe: not listed in BUILDING.md",
    ]


def test_quick_play_with_the_light_proxy_engine_needs_no_lumaplay(tmp_path: Path) -> None:
    from core.pe_detector import inspect_game_folder
    from core.proxy_deployer import resolve_quick_play_plan
    from tests.test_v130_stage import _exe

    (tmp_path / "game").mkdir()
    (tmp_path / "game" / "one.exe").write_bytes(_exe({"uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"]}))
    (tmp_path / "rt" / "proxy").mkdir(parents=True)
    plan = resolve_quick_play_plan(
        inspect_game_folder(tmp_path / "game"), proxy_runtime_dir=tmp_path / "rt" / "proxy", capture_engine="legacy_r1_proxy"
    )
    assert plan.action == "setup_r1_proxy"
    assert json.dumps(plan.badge_text)
