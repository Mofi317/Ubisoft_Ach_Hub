"""The game's own loader survives every order of setup, damage, and rollback (found by a second review of 716c07c)."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from core import pe_detector, proxy_deployer
from core.compat_check import ACH_CORE, LIGHT_PROXY
from core.diagnostics import explain_missing_unlocks, parse_uplay_ach_debug_log, suggest_next_step
from core.file_deployer import FileDeployer
from core.proxy_deployer import (
    deploy_r1_proxy,
    get_deployment_manifest_entry,
    is_universal_proxy_dll,
    resolve_quick_play_plan,
    rollback_from_manifest_entry,
    rollback_r1_proxy,
)
from tests.test_persistent_rollback import _make_orig_loader_dll, _make_proxy_dll
from tests.test_pe_detector import _build_synthetic_pe
from tests.test_v130_native_proxy_saves import Exclusive

LOADER, OTHER, ORIG = "uplay_r1_loader64.dll", "upc_r1_loader64.dll", "uplay_r1_orig64.dll"
FUNCTIONS = ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"]


class Game:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp, self.dir, self.proxies = tmp_path, tmp_path / "game", tmp_path / "proxy"
        self.dir.mkdir()
        self.proxies.mkdir()
        self.manifest, self.backups = tmp_path / "manifest.json", tmp_path / "backups"
        self.loader, self.orig = self.dir / LOADER, self.dir / ORIG
        self.exe = self.add_exe("Game.exe", LOADER)
        self.original = _make_orig_loader_dll()
        self.loader.write_bytes(self.original)
        (self.proxies / "uplay_r1_proxy64.dll").write_bytes(_make_proxy_dll())

    def add_exe(self, name: str, loader: str) -> Path:
        exe = self.dir / name
        exe.write_bytes(_build_synthetic_pe(arch="x64", static_imports={loader: FUNCTIONS}))
        return exe

    def install(self, exe: Path | None = None) -> proxy_deployer.ProxyDeploymentReport:
        game = {"name": "Game", "slug": "game", "steam_appid": "1001", "achievements": {"1": {}}}
        return deploy_r1_proxy(game, self.dir, main_exe=exe or self.exe, proxy_runtime_dir=self.proxies,
                               backup_root=self.backups, manifest_path=self.manifest)

    def rollback(self, report: proxy_deployer.ProxyDeploymentReport | None = None) -> list[str]:
        if report is not None:
            return rollback_r1_proxy(report)
        entry = get_deployment_manifest_entry(self.dir, manifest_path=self.manifest)[0]
        assert entry is not None
        return rollback_from_manifest_entry(entry, manifest_path=self.manifest, allowed_backup_root=self.backups)

    def recorded(self) -> bool:
        return get_deployment_manifest_entry(self.dir, manifest_path=self.manifest)[0] is not None


@pytest.fixture
def game(tmp_path: Path) -> Game:
    return Game(tmp_path)


@pytest.mark.parametrize("session", [True, False], ids=["same session", "from the record"])
@pytest.mark.parametrize("proxy_left", [True, False], ids=["proxy still there", "proxy gone"])
def test_rollback_uses_the_preserved_loader_if_the_backup_is_gone(game: Game, session: bool, proxy_left: bool) -> None:
    report = game.install()
    assert report.ok, report.errors
    Path(report.backups[0].backup_path).unlink()
    if not proxy_left:
        game.loader.unlink()  # for example removed by the antivirus
    game.rollback(report if session else None)
    assert game.loader.read_bytes() == game.original


@pytest.mark.parametrize("session", [True, False], ids=["same session", "from the record"])
def test_the_last_copy_is_kept_if_it_cannot_be_put_back(game: Game, session: bool) -> None:
    report = game.install()
    Path(report.backups[0].backup_path).unlink()
    game.loader.unlink()
    with mock.patch.object(FileDeployer, "deploy_file", return_value=mock.Mock(status="failed", message="disk full")):
        errors = game.rollback(report if session else None)
    assert errors and game.orig.read_bytes() == game.original and game.recorded()
    game.rollback()  # the next try works
    assert game.loader.read_bytes() == game.original


def test_a_second_loader_does_not_take_the_place_of_the_first(game: Game) -> None:
    assert game.install().ok
    second = game.add_exe("Second.exe", OTHER)
    other = game.original + b"B"
    (game.dir / OTHER).write_bytes(other)
    report = game.install(second)
    assert not report.ok and "Rollback Last Setup" in report.errors[0]
    assert game.orig.read_bytes() == game.original and (game.dir / OTHER).read_bytes() == other
    assert game.rollback() == [] and game.loader.read_bytes() == game.original


def test_an_update_of_the_same_loader_is_still_possible(game: Game) -> None:
    assert game.install().ok
    updated = game.original + b"new"
    game.loader.write_bytes(updated)  # a game update replaced the proxy
    assert game.install().ok and game.orig.read_bytes() == updated


def test_a_file_that_was_there_before_the_setup_stays(game: Game) -> None:
    game.orig.write_bytes(game.original)
    assert game.install().ok and game.install().ok
    assert game.rollback() == []
    assert game.loader.read_bytes() == game.original and game.orig.read_bytes() == game.original


def test_a_normal_reinstall_leaves_nothing_behind(game: Game) -> None:
    before = {p.name for p in game.dir.iterdir()}
    assert game.install().ok and game.install().ok
    assert game.rollback() == [] and {p.name for p in game.dir.iterdir()} == before


@pytest.mark.parametrize("engine", ["auto", "legacy_r1_proxy"])
def test_quick_play_repairs_a_proxy_without_its_original(game: Game, engine: str) -> None:
    (game.proxies / "ach_core64.dll").write_bytes(_build_synthetic_pe(arch="x64", is_dll=True, exports=["ACH_CORE_IsUniversalEngine"]))
    assert game.install().ok

    def action() -> str:
        inspection = pe_detector.inspect_game_folder(game.dir, main_exe=game.exe)
        return resolve_quick_play_plan(inspection, proxy_runtime_dir=game.proxies, capture_engine=engine).action

    assert action() == "launch_proxy"
    game.orig.unlink()
    assert action() == "setup_r1_proxy"
    assert game.install().ok and game.orig.read_bytes() == game.original and is_universal_proxy_dll(game.loader)
    assert action() == "launch_proxy"


def test_a_check_deep_in_the_engine_is_found(game: Game) -> None:
    game.loader.write_bytes(_build_synthetic_pe(arch="x64", is_dll=True, exports=[*FUNCTIONS, "UPLAY_Extra"], cert_signer="Ubisoft Entertainment"))
    chain = ["A", "B", "C", "D"]
    game.exe.write_bytes(_build_synthetic_pe(arch="x64", static_imports={LOADER: FUNCTIONS, "A.dll": ["a"]}))
    for name, following in zip(chain, chain[1:]):
        (game.dir / f"{name}.dll").write_bytes(
            _build_synthetic_pe(arch="x64", is_dll=True, exports=[name.lower()], static_imports={f"{following}.dll": [following.lower()]}))
    last = _build_synthetic_pe(arch="x64", is_dll=True, exports=["d"], static_imports={LOADER: ["UPLAY_Extra"]})
    (game.dir / "D.dll").write_bytes(last)
    assert pe_detector.missing_proxy_exports(game.exe, LOADER, game.proxies / "uplay_r1_proxy64.dll") == ["UPLAY_Extra"]
    assert not game.install().ok
    (game.dir / "D.dll").write_bytes(last + b"checking DLL signature")
    assert pe_detector.refuses_replaced_loader(game.exe, game.loader)


def _newest_backup(game: Game, report: proxy_deployer.ProxyDeploymentReport) -> Path:
    return next(Path(b.backup_path) for b in reversed(report.backups) if Path(b.original_path).name == LOADER)


@pytest.mark.parametrize("session", [True, False], ids=["same session", "from the record"])
def test_the_updated_loader_comes_back_and_not_an_older_one(game: Game, session: bool) -> None:
    assert game.install().ok
    updated = game.original + b"new"
    game.loader.write_bytes(updated)  # a game update
    report = game.install()
    _newest_backup(game, report).unlink()
    assert game.rollback(report if session else None) == []
    assert game.loader.read_bytes() == updated


def test_success_is_reported_only_if_the_right_loader_is_back(game: Game) -> None:
    report = game.install()
    _newest_backup(game, report).unlink()
    game.orig.write_bytes(game.original + b"another crack")  # not the file that the setup replaced
    assert game.rollback() and game.recorded()


def test_a_moved_hub_folder_still_repairs(game: Game) -> None:
    assert game.install().ok
    moved = game.tmp / "moved"
    game.backups.rename(moved)
    game.backups = moved
    game.orig.unlink()
    assert game.install().ok and game.orig.read_bytes() == game.original


def test_a_leftover_proxy_under_the_other_name_does_not_lock_the_game_out(game: Game) -> None:
    game.loader.write_bytes(_make_proxy_dll())  # its original and its record are gone
    second = game.add_exe("Second.exe", OTHER)
    (game.dir / OTHER).write_bytes(game.original)
    assert game.install(second).ok and game.orig.read_bytes() == game.original


def test_ownership_survives_a_verification_of_the_game_files(game: Game) -> None:
    before = {p.name for p in game.dir.iterdir()}
    assert game.install().ok
    game.loader.write_bytes(game.original)  # the store put the same loader back
    assert game.install().ok and game.install().ok
    assert game.rollback() == [] and {p.name for p in game.dir.iterdir()} == before


@pytest.mark.parametrize("session", [True, False], ids=["same session", "from the record"])
def test_a_blocked_loader_stops_the_rollback(game: Game, session: bool) -> None:
    report = game.install()
    proxy = game.loader.read_bytes()
    block = Exclusive(game.loader)  # like an antivirus that denies access
    try:
        errors = game.rollback(report if session else None)
    finally:
        block.release()
    assert errors and game.recorded() and game.orig.read_bytes() == game.original and game.loader.read_bytes() == proxy
    assert game.rollback() == [] and game.loader.read_bytes() == game.original


def test_a_new_setup_after_both_files_were_removed_uses_the_backup(game: Game) -> None:
    assert game.install().ok
    game.loader.unlink()
    game.orig.unlink()
    assert game.install().ok and game.orig.read_bytes() == game.original
    assert game.rollback() == [] and game.loader.read_bytes() == game.original


def test_the_loader_keeps_its_name_if_the_exe_does_not_tell_it(game: Game) -> None:
    game.exe.write_bytes(_build_synthetic_pe(arch="x64", static_imports={"KERNEL32.dll": ["LoadLibraryW"]}))
    game.loader.rename(game.dir / OTHER)
    assert game.install().ok and is_universal_proxy_dll(game.dir / OTHER)
    (game.dir / OTHER).unlink()  # the antivirus removed the proxy
    assert game.install().ok and is_universal_proxy_dll(game.dir / OTHER) and not game.loader.exists()
    assert game.rollback() == [] and (game.dir / OTHER).read_bytes() == game.original


def test_ownership_is_known_below_another_setup(game: Game) -> None:
    game.orig.write_bytes(game.original)
    assert game.install().ok
    proxy_deployer.record_deployment_in_manifest(
        game_dir=game.dir, exe_dir=game.dir, game_id="1001", mode="ach_core", deployed_files=[], renamed_originals=[], backups=[],
        created_files=[], backup_root=game.backups, had_foreign_version=False, manifest_path=game.manifest)
    assert game.install().ok and game.rollback() == []
    assert game.orig.read_bytes() == game.original


def test_a_lost_codex_fallback_is_put_back_and_not_the_ali213_loader(game: Game) -> None:
    game.exe.write_bytes(_build_synthetic_pe(arch="x64", static_imports={LOADER: FUNCTIONS}))
    ali = _build_synthetic_pe(arch="x64", is_dll=True, exports=FUNCTIONS) + b"ALI213.ini ALI213_UPlay"
    codex = _build_synthetic_pe(arch="x64", is_dll=True, exports=FUNCTIONS) + b"codex"
    game.loader.write_bytes(ali)
    fallback = game.tmp / "fallback"
    fallback.mkdir()
    (fallback / "codex.dll").write_bytes(codex)
    with (mock.patch.object(proxy_deployer, "is_ali213_emulator_dll", lambda p: (b"ALI213" in Path(p).read_bytes(), ["ALI213"])),
          mock.patch.object(proxy_deployer, "can_sideload_version_iat_hook", return_value=(False, [])),
          mock.patch.object(proxy_deployer, "find_compatible_codex_fallback", return_value=(fallback / "codex.dll", None)) as find):
        assert game.install().ok and game.orig.read_bytes() == codex
        game.orig.unlink()
        assert game.install().ok and game.orig.read_bytes() == codex
        game.orig.unlink()
        find.return_value = None
        report = game.install()
        assert not report.ok and "Rollback Last Setup" in report.errors[0]
        assert game.rollback() == [] and game.loader.read_bytes() == ali


OPTIONS = " | SteamAppId=1001 | WriteGSE=1 | WriteGoldberg=1 | MapEntries=1 | IdOffset=0\n"
BROKEN = (f"[x64] DLL loaded: Self={LOADER} | Base=0x1 | Orig={ORIG} (LAZY){OPTIONS}"
          f"[x64] Universal Proxy initialized. Self={LOADER} | Orig={ORIG} (MISSING){OPTIONS}")


def test_a_missing_original_is_named_as_the_reason(tmp_path: Path) -> None:
    log = tmp_path / "uplay_ach_debug.log"
    log.write_text(BROKEN * 4, encoding="utf-8")
    hints = explain_missing_unlocks(parse_uplay_ach_debug_log(log), tmp_path)
    assert ORIG in hints[0] and "Setup & Play Now" in hints[0] and "sent no unlock" not in " ".join(hints)
    assert suggest_next_step(log, [ACH_CORE, LIGHT_PROXY]) == ""  # these sessions say nothing about the game


CAUGHT = (f"[x64] DLL loaded: Self=version.dll | Base=0x1 | Orig=ach_core_dynamic (LAZY){OPTIONS}"
          f"[x64] UPLAY_ACH_EarnAchievement -> RawID=1 | MappedID=1 -> Key=FIRST | Module={LOADER}\n")
DAMAGED = "[x64] ERROR: GSE/achievements.json is damaged and was left as it is (copy: c); FIRST was not saved.\n"
GSE = "[x64] GSE Saves [failed] -> GSE/achievements.json (FIRST)\n"
GOLDBERG = "[x64] WARNING: GB is locked by another program; will try FIRST again.\n[x64] Goldberg Saves [failed] -> GB/achievements.json (FIRST)\n"
LATER = "[x64] Saved in the background: FIRST\n"


@pytest.mark.parametrize("log, settled", [
    (DAMAGED + GSE + GOLDBERG + LATER, False),
    (GSE + GOLDBERG + LATER, False),
    (GSE + GOLDBERG + LATER * 2, True),
    (GOLDBERG + LATER, True),
    (DAMAGED + GSE, False),
], ids=["one file damaged", "one of two saved", "both saved", "the only one saved", "damaged only"])
def test_a_later_save_settles_only_what_it_saved(tmp_path: Path, log: str, settled: bool) -> None:
    summary = parse_uplay_ach_debug_log(CAUGHT + log)
    assert (not summary.errors) == settled
    assert ("Saved, but no popup?" in explain_missing_unlocks(summary, tmp_path)[0]) == settled
