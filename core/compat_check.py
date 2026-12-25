"""Read-only compatibility check: tells, before anything is installed, whether a game can work with the Hub.

    python -m core.compat_check "C:\\Games"          check a game folder, or every game inside a folder
    python -m core.compat_check --coverage           show which kinds of games are live-tested

Verdicts
    supported    every check passed and the same kind of game (API + architecture + method) passed a live test
    unconfirmed  nothing blocks it, but something could not be proven from the files
    unsupported  the Hub cannot, or must not, capture achievements in this game

It never writes to the game folder and never starts the game. "supported" is a prediction, not a guarantee.
"""

from __future__ import annotations

import argparse
import json
import mmap
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.pe_detector import (
    ALL_UBISOFT_LOADER_NAMES,
    PROFILE_NONE,
    PROFILE_ORBIT_ONLY,
    PROFILE_UPC_R2,
    GameFolderInspection,
    _BIN_DIR_NAMES,
    _iter_files_bounded,
    analyze_ach_core_carrier_imports,
    can_sideload_version_iat_hook,
    find_anti_cheat,
    inspect_ach_core_ownership,
    inspect_game_folder,
    refuses_replaced_loader,
)
from core.proxy_deployer import detect_ali213_in_inspection, lumaplay_can_run
from core.runtime_paths import PROJECT_ROOT

SUPPORTED = "supported"
UNCONFIRMED = "unconfirmed"
UNSUPPORTED = "unsupported"

LIGHT_PROXY = "light_proxy"
ACH_CORE = "ach_core"
SIDELOAD = "sideload"
LUMAPLAY = "lumaplay"

# (API, architecture, method) -> game that passed a full live test. Keep in step with TESTED_GAMES.md.
LIVE_TESTED: Dict[Tuple[str, str, str], str] = {
    ("R1", "x86", LIGHT_PROXY): "Far Cry 3",
    ("R1", "x86", ACH_CORE): "Far Cry 3",
    ("R1", "x64", SIDELOAD): "Assassin's Creed Rogue",
    ("R1", "x64", ACH_CORE): "Assassin's Creed Rogue",
    ("R2", "x64", LIGHT_PROXY): "Scott Pilgrim vs. The World: Complete Edition",
    ("R2", "x64", ACH_CORE): "Scott Pilgrim vs. The World: Complete Edition",
}

_ACH_FUNCTIONS = frozenset(
    {"UPLAY_ACH_EarnAchievement", "UPLAY_ACH_Write", "UPLAY_WIN_SetActionsCompleted", "UPC_AchievementUnlock"}
)


@dataclass(frozen=True)
class CompatReport:
    folder: str
    verdict: str
    game: Optional[str] = None
    exe: Optional[str] = None
    api: Optional[str] = None
    arch: Optional[str] = None
    methods: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)


def load_games_db(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    data = json.loads((path or PROJECT_ROOT / "games_db.json").read_text(encoding="utf-8"))
    return list(data.get("games", []))


def _match_db(folder: Path, games: Sequence[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], Optional[Path]]:
    """Find a known game by EXE name up to three folders deep (`name_d3d11.exe` counts as `name.exe`)."""
    exes = {p.name.lower(): p for p in reversed(_iter_files_bounded(folder, ".exe", max_depth=3))}
    for game in games:
        name = str(game.get("exe") or "").strip().lower()
        if not name:
            continue
        for candidate in (f"{Path(name).stem}_d3d11.exe", name):
            if candidate in exes:
                return game, exes[candidate]
    return None, None


def _mentions_loader(path: Path) -> bool:
    """True if the file holds a Ubisoft loader name as text, which hints at LoadLibrary instead of an import."""
    try:
        with path.open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as data:
            for name in ALL_UBISOFT_LOADER_NAMES:
                stem = name[: -len(".dll")]
                if data.find(stem.encode("ascii")) >= 0 or data.find(stem.encode("utf-16-le")) >= 0:
                    return True
    except (OSError, ValueError):
        pass
    return False


def _available_methods(insp: GameFolderInspection, exe: Path, api: str) -> Tuple[List[str], List[str]]:
    methods: List[str] = []
    notes: List[str] = []
    report = insp.exe_report
    wanted = {n.lower() for n in (report.imported_loaders if report else [])}
    ali213 = detect_ali213_in_inspection(insp, exe.parent)
    local_loader = next(
        (ld.path for ld in insp.folder_loaders if ld.path.parent == exe.parent and ld.filename.lower() in wanted), None)

    if ali213 is not None:
        ok, why = can_sideload_version_iat_hook(exe)
        if api == "R1" and ok:
            methods.append(SIDELOAD)
        else:
            notes.append(f"ALI213 loader '{ali213[0]}' refuses the light proxy" + ("" if ok else f"; {' '.join(why)}"))
    elif local_loader and refuses_replaced_loader(exe, local_loader):
        notes.append("The game checks the signature of its Ubisoft loader and refuses the light proxy.")
    elif local_loader:
        methods.append(LIGHT_PROXY)
    else:
        notes.append("The Ubisoft loader is not beside the game EXE, so the light proxy has nothing to replace.")

    carriers = analyze_ach_core_carrier_imports(exe).imported_carriers
    free = [
        c for c in carriers
        if not (exe.parent / c).exists() or inspect_ach_core_ownership(exe.parent / c).is_ach_core
    ]
    if free:
        methods.append(ACH_CORE)
    elif carriers:
        notes.append(f"ach_core: {', '.join(carriers)} already belongs to another tool.")
    else:
        notes.append("ach_core: the game imports none of the DLL names it can use.")
    return methods, notes


def methods_to_try(insp: GameFolderInspection) -> List[str]:
    """Methods that may work in this game, best first. A hint only: protected EXEs hide what they import."""
    if insp.main_exe is None:
        return []
    found, _notes = _available_methods(insp, insp.main_exe, "R2" if insp.profile == PROFILE_UPC_R2 else "R1")
    if lumaplay_can_run(insp):
        found.append(LUMAPLAY)
    return [method for method in (ACH_CORE, SIDELOAD, LIGHT_PROXY, LUMAPLAY) if method in found]


def check_game_folder(folder: Path | str, games: Optional[Sequence[Dict[str, Any]]] = None) -> CompatReport:
    """Inspect one game folder. Read-only."""
    root = Path(folder)
    db = load_games_db() if games is None else games
    game, known_exe = _match_db(root, db)
    insp = inspect_game_folder(root, main_exe=known_exe)
    title = str(game.get("name")) if game else None

    if insp.main_exe is None or insp.exe_report is None or not insp.exe_report.is_valid_pe:
        return CompatReport(str(root), UNSUPPORTED, title, reasons=["No readable game EXE was found."])

    exe = insp.main_exe
    profile = insp.profile
    api = None if profile in (PROFILE_NONE, PROFILE_ORBIT_ONLY) else ("R2" if profile == PROFILE_UPC_R2 else "R1")

    def done(verdict: str, reasons: List[str], methods: Optional[List[str]] = None) -> CompatReport:
        return CompatReport(str(root), verdict, title, str(exe), api, insp.arch, methods or [], reasons)

    anti_cheat = find_anti_cheat(root, exe.parent)
    if anti_cheat:
        return done(UNSUPPORTED, [f"{anti_cheat} found. Do not add DLLs to this game: it can lead to a ban."])
    if insp.arch not in ("x86", "x64"):
        return done(UNSUPPORTED, [f"Unsupported architecture: {insp.arch}."])
    if profile == PROFILE_ORBIT_ONLY:
        return done(UNSUPPORTED, ["Uses only the old Orbit API, which has no achievement calls."])
    if api is None:
        if game or insp.folder_loaders or _mentions_loader(exe):
            return done(UNCONFIRMED, ["The Ubisoft API is not in the import tables; the game may load it while running."])
        return done(UNSUPPORTED, ["No Ubisoft achievement API was found in this game."])

    reasons: List[str] = []
    called = {fn for fns in insp.exe_report.loader_functions.values() for fn in fns}
    called.update(insp.exe_report.imported_uplay_functions)
    if not called & _ACH_FUNCTIONS:
        reasons.append("No known achievement function is imported; the game may look it up while running.")
    methods, notes = _available_methods(insp, exe, api)
    if not methods:
        return done(UNCONFIRMED, reasons + ["No capture method fits these files as they are."] + notes)
    if game is None:
        reasons.append("Not in games_db.json: achievement names are missing and must be fetched first.")
    else:
        if game.get("arch") and game["arch"] != insp.arch:
            reasons.append(f"games_db.json lists {game['arch']}, but this EXE is {insp.arch}.")
        if game.get("generation") and game["generation"] != api:
            reasons.append(f"games_db.json lists {game['generation']}, but this EXE uses {api}.")

    tested = {m: LIVE_TESTED[(api, insp.arch, m)] for m in methods if (api, insp.arch, m) in LIVE_TESTED}
    if not tested:
        reasons.append(f"No {api} {insp.arch} game has passed a live test with: {', '.join(methods)}.")
    if reasons:
        return done(UNCONFIRMED, reasons + notes, methods)
    proof = [f"{m}: same kind of game passed a live test ({name})." for m, name in tested.items()]
    return done(SUPPORTED, proof + notes, methods)


def check_path(path: Path | str, games: Optional[Sequence[Dict[str, Any]]] = None) -> List[CompatReport]:
    """Check one game, or each subfolder when `path` is a library folder without a game EXE of its own."""
    root = Path(path)
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    db = load_games_db() if games is None else games
    subdirs = sorted(p for p in root.iterdir() if p.is_dir())
    is_game = any(root.glob("*.exe")) or any(
        d.name.lower() in _BIN_DIR_NAMES and any(d.glob("*.exe")) for d in subdirs
    )
    if not is_game:
        # Folders without a game EXE (Support, _Installer, ...) are not games and are left out.
        found = [r for r in (check_game_folder(p, db) for p in subdirs) if r.exe]
        if found:
            return found
    return [check_game_folder(root, db)]


def coverage(games: Sequence[Dict[str, Any]]) -> List[Tuple[str, str, int, List[str]]]:
    """Per (API, architecture): how many known games there are and which methods passed a live test."""
    counts = Counter((str(g.get("generation")), str(g.get("arch"))) for g in games)
    return [
        (api, arch, n, [f"{m} ({name})" for (a, b, m), name in LIVE_TESTED.items() if (a, b) == (api, arch)])
        for (api, arch), n in counts.most_common()
    ]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.compat_check", description="Read-only game compatibility check.")
    parser.add_argument("paths", nargs="*", help="game folder, or a folder that holds several games")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--coverage", action="store_true", help="show live-test coverage of the known games")
    args = parser.parse_args(argv)
    if not args.paths and not args.coverage:
        parser.error("give a folder, or use --coverage")
    games = load_games_db()
    if args.coverage:
        for api, arch, n, tested in coverage(games):
            print(f"{api} {arch}: {n} known games | live-tested: {', '.join(tested) or 'nothing yet'}")
    reports: List[CompatReport] = []
    for raw in args.paths:
        try:
            reports.extend(check_path(raw, games))
        except OSError as exc:
            print(f"Cannot read folder: {exc}", file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps([asdict(r) for r in reports], indent=2, ensure_ascii=False))
        return 0
    for r in reports:
        print(f"\n[{r.verdict.upper()}] {r.game or Path(r.folder).name}")
        if r.exe:
            print(f"  {Path(r.exe).name} | {r.api or 'no API'} | {r.arch} | methods: {', '.join(r.methods) or 'none'}")
        for reason in r.reasons:
            print(f"  - {reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
